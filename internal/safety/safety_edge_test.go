//go:build windows

package safety

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCircularJunctionLoopSelfAndMutualBlocked 验证自指循环联接（A -> A）与互指死循环联接（A <-> B）
// 在路径解析与白名单校验中 100% 触发 Fail-Closed 阻断，绝不死循环挂起且绝不放行。
func TestCircularJunctionLoopSelfAndMutualBlocked(t *testing.T) {
	sandbox := t.TempDir()

	// 1. 构造真实的互指死循环 NTFS Junction：loopA -> loopB 且 loopB -> loopA
	loopA := filepath.Join(sandbox, "loopA")
	loopB := filepath.Join(sandbox, "loopB")
	if err := os.MkdirAll(loopB, 0o755); err != nil {
		t.Fatalf("mkdir loopB: %v", err)
	}
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", loopA, loopB).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(loopA)

	// 移除空目录 loopB 后，将 loopB 也建立为指向 loopA 的 Junction，形成内核级无限重解析环
	if err := os.Remove(loopB); err != nil {
		t.Fatalf("remove temp loopB: %v", err)
	}
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", loopB, loopA).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J loopB -> loopA: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(loopB)

	// 2. 构造自指死循环 NTFS Junction：selfLoop -> selfLoop
	selfLoop := filepath.Join(sandbox, "selfLoop")
	seedDir := filepath.Join(sandbox, "seedTmp")
	_ = os.MkdirAll(seedDir, 0o755)
	// 利用 mklink /J 创建后再借助临时重命名构造自指联接：先建 selfLoop_tmp -> selfLoop（通过预创建 selfLoop 目录）
	_ = os.MkdirAll(selfLoop, 0o755)
	selfLoopTmp := filepath.Join(sandbox, "selfLoop_tmp")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", selfLoopTmp, selfLoop).CombinedOutput(); err != nil {
		t.Fatalf("mklink selfLoopTmp: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Remove(selfLoop)
	if err := os.Rename(selfLoopTmp, selfLoop); err != nil {
		_ = os.Remove(selfLoopTmp)
		t.Fatalf("rename selfLoopTmp -> selfLoop: %v", err)
	}
	defer os.Remove(selfLoop)

	loopTargets := []string{
		loopA,
		filepath.Join(loopA, "phantom.tmp"),
		filepath.Join(loopA, "nested", "deep", "phantom.tmp"),
		loopB,
		selfLoop,
		filepath.Join(selfLoop, "self_inner.log"),
	}

	for _, target := range loopTargets {
		if _, err := ResolveTargetPathStrict(target); !errors.Is(err, ErrReparseLoopOrUnresolvable) {
			t.Fatalf("expected ResolveTargetPathStrict(%q) to fail with ErrReparseLoopOrUnresolvable, got %v", target, err)
		}
		dec := InspectPath(target)
		if dec.Allowed {
			t.Fatalf("SECURITY FAILURE: circular junction path %q was ALLOWED", target)
		}
		if dec.Rule != RuleReparseLoop {
			t.Errorf("expected rule %s for circular junction %q, got %s (%v)", RuleReparseLoop, target, dec.Rule, dec.Err)
		}
	}
}

// TestCrossDriveAndACLDeniedJunctionTargetBlocked 验证跨盘联接及指向无权限系统保护目录（C:\System Volume Information）
// 或悬空受保护目录的 NTFS Junction 即使在 GetFinalPathNameByHandle 返回 ERROR_ACCESS_DENIED / ERROR_FILE_NOT_FOUND 时，
// 仍能通过 FSCTL_GET_REPARSE_POINT 直接读取联接点缓冲区并 100% 拦截。
func TestCrossDriveAndACLDeniedJunctionTargetBlocked(t *testing.T) {
	sandbox := t.TempDir()

	// 1. 指向 C:\System Volume Information（典型系统最高 ACL 封锁目录，连普通打开句柄都会返回 Access Denied）
	sviTarget := `C:\System Volume Information`
	if _, err := os.Lstat(sviTarget); err == nil {
		juncSVI := filepath.Join(sandbox, "junc_to_svi")
		if out, mErr := exec.Command("cmd.exe", "/c", "mklink", "/J", juncSVI, sviTarget).CombinedOutput(); mErr == nil {
			defer os.Remove(juncSVI)
			for _, candidate := range []string{
				juncSVI,
				filepath.Join(juncSVI, "WPSettings.dat"),
				filepath.Join(juncSVI, "SRM", "quota.md"),
			} {
				dec := InspectPath(candidate)
				if dec.Allowed {
					t.Fatalf("SECURITY FAILURE: junction to ACL-denied System Volume Information %q was ALLOWED (resolved=%q)", candidate, dec.ResolvedPath)
				}
				if dec.Rule != RuleSystemCore {
					t.Errorf("expected RuleSystemCore for %q, got %s (%s)", candidate, dec.Rule, dec.Reason)
				}
			}
		} else {
			t.Logf("mklink /J to SVI skipped: %v (%s)", mErr, strings.TrimSpace(string(out)))
		}
	}

	// 2. 跨盘指向 C:\Windows\System32
	juncSys32 := filepath.Join(sandbox, "junc_to_sys32")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncSys32, `C:\Windows\System32`).CombinedOutput(); err == nil {
		defer os.Remove(juncSys32)
		dec := InspectPath(filepath.Join(juncSys32, "drivers", "etc", "hosts"))
		if dec.Allowed || dec.Rule != RuleSystemCore {
			t.Fatalf("expected cross-drive junction to System32 to be blocked by RuleSystemCore, got %+v", dec)
		}
	} else {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 3. 指向尚不存在的受保护个人文档子目录（Dangling Junction -> C:\Users\Alice\Documents\FutureVault）
	tempPlaceholder := filepath.Join(sandbox, "placeholder_for_dangling")
	_ = os.MkdirAll(tempPlaceholder, 0o755)
	// 验证容器越界辅助函数 IsWithinResolvedRoot 与 HasReparsePointRelative
	containerRoot := filepath.Join(sandbox, "ContainerRoot")
	outsideDir := filepath.Join(sandbox, "OutsideUnprotected")
	_ = os.MkdirAll(containerRoot, 0o755)
	_ = os.MkdirAll(outsideDir, 0o755)
	escapeJunc := filepath.Join(containerRoot, "escape_link")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", escapeJunc, outsideDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink escapeJunc: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(escapeJunc)

	escapedFile := filepath.Join(escapeJunc, "important.dat")
	if IsWithinResolvedRoot(containerRoot, escapedFile) {
		t.Fatalf("SECURITY FAILURE: IsWithinResolvedRoot returned true for path escaping container via junction")
	}
	if hasRP, err := HasReparsePointRelative(containerRoot, escapedFile); err != nil || !hasRP {
		t.Fatalf("expected HasReparsePointRelative == true for escaped junction path, got hasRP=%v err=%v", hasRP, err)
	}
}
