//go:build windows

package cleaner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
)

// TestCleanerACLDeniedConcurrentENOENTAndJunctionSwapResilience 验证 cleaner 模块在同时遭遇：
//  1. ACL 拒绝访问子目录（模拟 System Volume Information / 其他用户受限目录）
//  2. 扫描后清理前文件被并发移除（TOCTOU ENOENT，覆盖彻底删除与回收站双模式）
//  3. 扫描后清理前子目录被并发替换为指向外部目录的 NTFS Junction（TOCTOU 联接穿透攻击）
// 时做到零 panic、零死锁、零协程泄漏、不虚增释放字节且 100% 保护联接目标。
func TestCleanerACLDeniedConcurrentENOENTAndJunctionSwapResilience(t *testing.T) {
	sandbox := t.TempDir()
	tempContainer := filepath.Join(sandbox, "MockTempContainer")
	normalSub := filepath.Join(tempContainer, "normal_sub")
	aclDeniedDir := filepath.Join(tempContainer, "acl_denied_vault")
	swapSub := filepath.Join(tempContainer, "toctou_swap_dir")
	externalTarget := filepath.Join(sandbox, "ExternalImportantProject")

	for _, d := range []string{normalSub, aclDeniedDir, swapSub, externalTarget} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	validFile := filepath.Join(normalSub, "valid_clean.tmp")
	vanishFile := filepath.Join(normalSub, "vanish_concurrently.tmp")
	swapPlaceholder := filepath.Join(swapSub, "same_name.tmp")
	externalVictim := filepath.Join(externalTarget, "same_name.tmp")
	aclProtectedFile := filepath.Join(aclDeniedDir, "secret_service.dat")

	mustWriteBytes(t, validFile, 2048)
	mustWriteBytes(t, vanishFile, 4096)
	mustWriteBytes(t, swapPlaceholder, 1024)
	mustWriteBytes(t, externalVictim, 9999)
	mustWriteBytes(t, aclProtectedFile, 8192)

	// 使用 icacls 对 aclDeniedDir 施加真实 NTFS DACL 拒绝访问权限（测试结束后自动恢复以便 TempDir 清理）
	applyTemporaryACLDeny(t, aclDeniedDir)

	goroutinesBefore := runtime.NumGoroutine()

	eng := NewEngine(
		WithCategorySpecsBuilder(func() []CategorySpec {
			return []CategorySpec{
				{
					ID:             CatUserTemp,
					Name:           "边界测试临时目录",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:                 "user_temp:edge",
							Name:               "含受限目录与并发竞争的临时根",
							Kind:               TargetKindDirectory,
							Roots:              []string{tempContainer},
							Recursive:          true,
							RemoveEmptySubdirs: true,
						},
					},
				},
			}
		}),
	)

	// 1. 执行并发安全扫描：ACL 拒绝访问目录必须静默跳过，仅统计 3 个可读文件（2048 + 4096 + 1024 = 7168）
	scanRep, err := eng.ScanSafe(context.Background(), nil)
	if err != nil {
		t.Fatalf("ScanSafe failed on ACL-restricted directory: %v", err)
	}
	const wantScanned = 2048 + 4096 + 1024
	if scanRep.TotalSizeBytes != wantScanned {
		t.Fatalf("expected scanned bytes == %d (excluding ACL-denied dir), got %d", wantScanned, scanRep.TotalSizeBytes)
	}

	// 2. 制造极端 TOCTOU 竞争：
	//    (a) 并发删除 vanishFile（模拟后台进程自行清理了临时文件 ENOENT）
	if err := os.Remove(vanishFile); err != nil {
		t.Fatalf("remove vanishFile: %v", err)
	}
	//    (b) 将 swapSub 原目录移除并替换为指向 externalTarget 的 NTFS Junction！
	if err := os.RemoveAll(swapSub); err != nil {
		t.Fatalf("remove swapSub: %v", err)
	}
	junctionMounted := false
	if out, mErr := exec.Command("cmd.exe", "/c", "mklink", "/J", swapSub, externalTarget).CombinedOutput(); mErr == nil {
		junctionMounted = true
		defer os.Remove(swapSub)
	} else {
		t.Logf("mklink /J skipped in TOCTOU swap test: %v (%s)", mErr, strings.TrimSpace(string(out)))
	}

	logMgr, _ := logger.NewManager(sandbox)
	sess, _ := logMgr.StartSession(logger.SessionOptions{
		Enabled:    true,
		Trigger:    "edge_test",
		DeleteMode: "permanent",
		Level:      "safe",
	})

	// 3. 执行彻底删除清理：验证仅释放真实删除的 validFile (2048B)，vanishFile 不虚增，externalVictim 毫发无损！
	cleanRes, err := eng.ExecuteClean(context.Background(), CleanRequest{
		SelectedIDs: []string{CatUserTemp},
		DeleteMode:  config.DeleteModePermanent,
	}, sess, nil)
	if err != nil {
		t.Fatalf("ExecuteClean failed under TOCTOU/ACL conditions: %v", err)
	}

	if cleanRes.Summary.DeletedCount != 1 || cleanRes.Summary.FreedBytes != 2048 {
		t.Fatalf("expected DeletedCount=1 and FreedBytes=2048 (no ENOENT inflation or junction deletion), got %+v", cleanRes.Summary)
	}
	if junctionMounted && cleanRes.Summary.SkippedCount < 1 {
		t.Errorf("expected TOCTOU junction swap item to be counted as skipped, got %+v", cleanRes.Summary)
	}
	if _, err := os.Stat(externalVictim); err != nil {
		t.Fatalf("SECURITY FAILURE: external file behind TOCTOU junction was damaged: %v", err)
	}

	// 4. 验证回收站单文件回退模式下并发消失文件（ENOENT）同样零报错、零虚增释放量（先重建已被 RemoveEmptySubdirs 清理掉的空子目录 normalSub）
	if err := os.MkdirAll(normalSub, 0o755); err != nil {
		t.Fatalf("re-mkdir normalSub: %v", err)
	}
	rbEng := NewEngine(
		WithRecyclingProvider(RecyclingProvider{
			RecycleOne: func(absPath string) error {
				return os.Remove(absPath)
			},
		}),
		WithCategorySpecsBuilder(eng.specsBuilder),
	)
	lateVanish := filepath.Join(normalSub, "late_vanish_rb.tmp")
	mustWriteBytes(t, lateVanish, 1500)
	if _, err := rbEng.ScanSafe(context.Background(), nil); err != nil {
		t.Fatalf("rbEng rescan: %v", err)
	}
	_ = os.Remove(lateVanish)

	rbRes, rbErr := rbEng.ExecuteClean(context.Background(), CleanRequest{
		SelectedIDs: []string{CatUserTemp},
		DeleteMode:  config.DeleteModeRecycleBin,
	}, nil, nil)
	if rbErr != nil {
		t.Fatalf("ExecuteClean(recycle_bin) with concurrent ENOENT failed: %v", rbErr)
	}
	if rbRes.Summary.FreedBytes != 0 {
		t.Errorf("expected 0 freed bytes for vanished file in recycle mode, got %d", rbRes.Summary.FreedBytes)
	}

	// 5. 验证无协程泄漏
	time.Sleep(30 * time.Millisecond)
	goroutinesAfter := runtime.NumGoroutine()
	if goroutinesAfter > goroutinesBefore+2 {
		t.Errorf("potential goroutine leak: before=%d after=%d", goroutinesBefore, goroutinesAfter)
	}
}

// TestCleanerSelfLoopMutualLoopAndProtectedJunctionsBlocked 验证 cleaner 面对自指循环联接、父目录回环联接与跨盘系统目录联接 100% 阻断。
func TestCleanerSelfLoopMutualLoopAndProtectedJunctionsBlocked(t *testing.T) {
	sandbox := t.TempDir()
	tempRoot := filepath.Join(sandbox, "LoopTempRoot")
	subDir := filepath.Join(tempRoot, "sub")
	protectedVault := filepath.Join(sandbox, "ProtectedVault")
	for _, d := range []string{subDir, protectedVault} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	mustWriteBytes(t, filepath.Join(subDir, "normal.tmp"), 512)
	protectedSecret := filepath.Join(protectedVault, "do_not_delete.key")
	mustWriteBytes(t, protectedSecret, 16384)

	// 1. 子目录指回祖先根目录的循环联接（Directory Ancestor Loop: tempRoot\sub\loop_to_root -> tempRoot）
	loopToRoot := filepath.Join(subDir, "loop_to_root")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", loopToRoot, tempRoot).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(loopToRoot)

	// 2. 互指死循环联接（cycleA <-> cycleB）
	cycleA := filepath.Join(tempRoot, "cycleA")
	cycleB := filepath.Join(tempRoot, "cycleB")
	_ = os.MkdirAll(cycleB, 0o755)
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", cycleA, cycleB).CombinedOutput(); err == nil {
		defer os.Remove(cycleA)
		_ = os.Remove(cycleB)
		if out2, err2 := exec.Command("cmd.exe", "/c", "mklink", "/J", cycleB, cycleA).CombinedOutput(); err2 == nil {
			defer os.Remove(cycleB)
		} else {
			t.Logf("cycleB mklink warning: %v (%s)", err2, string(out2))
		}
	} else {
		t.Logf("cycleA mklink warning: %v (%s)", err, string(out))
	}

	// 3. 指向受保护目录与跨盘 System32 的联接
	juncProtected := filepath.Join(tempRoot, "junc_protected")
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncProtected, protectedVault).CombinedOutput(); err == nil {
		defer os.Remove(juncProtected)
	}
	juncSys32 := filepath.Join(tempRoot, "junc_sys32")
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncSys32, `C:\Windows\System32`).CombinedOutput(); err == nil {
		defer os.Remove(juncSys32)
	}

	guard := safety.NewGuard(safety.WithExtraProtectedSubtree(protectedVault, "ProtectedVault"))
	eng := NewEngine(
		WithGuard(guard),
		WithCategorySpecsBuilder(func() []CategorySpec {
			return []CategorySpec{
				{
					ID:             CatUserTemp,
					Name:           "循环联接防御测试",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:                 "ut:loop",
							Name:               "主临时根",
							Kind:               TargetKindDirectory,
							Roots:              []string{tempRoot, cycleA, juncProtected}, // 同时验证 Roots 本身为循环/联接点时亦被拦截！
							Recursive:          true,
							RemoveEmptySubdirs: true,
						},
					},
				},
			}
		}),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep, err := eng.ScanSafe(ctx, nil)
	if err != nil {
		t.Fatalf("ScanSafe hung or failed on directory loop junctions: %v", err)
	}
	if rep.TotalSizeBytes != 512 {
		t.Fatalf("expected only normal.tmp (512B) scanned, got %d", rep.TotalSizeBytes)
	}

	res, err := eng.ExecuteClean(ctx, CleanRequest{
		SelectedIDs: []string{CatUserTemp},
		DeleteMode:  config.DeleteModePermanent,
	}, nil, nil)
	if err != nil {
		t.Fatalf("ExecuteClean error: %v", err)
	}
	if res.Summary.FreedBytes != 512 {
		t.Errorf("expected FreedBytes == 512, got %d", res.Summary.FreedBytes)
	}
	if _, err := os.Stat(protectedSecret); err != nil {
		t.Fatalf("SECURITY FAILURE: protected target file destroyed through junction: %v", err)
	}
}

func applyTemporaryACLDeny(t *testing.T, dirPath string) {
	t.Helper()
	// S-1-1-0 为 Windows 通用 Everyone SID（不依赖系统语言是中文“Everyone”还是其他本地化名称），拒绝读取目录列表权限
	denyCmd := exec.Command("icacls.exe", dirPath, "/deny", "*S-1-1-0:(OI)(CI)(RD,REA,WD,AD,DC)")
	if out, err := denyCmd.CombinedOutput(); err != nil {
		t.Logf("icacls deny skipped in current environment: %v (%s)", err, strings.TrimSpace(string(out)))
		return
	}
	// 注册 Cleanup 在 TempDir 销毁前恢复权限（LIFO 顺序确保此 Cleanup 先于 t.TempDir() 的 RemoveAll 运行！）
	t.Cleanup(func() {
		_ = exec.Command("icacls.exe", dirPath, "/remove:d", "*S-1-1-0").Run()
		_ = exec.Command("icacls.exe", dirPath, "/reset", "/T", "/C").Run()
	})
}
