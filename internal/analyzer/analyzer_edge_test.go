//go:build windows

package analyzer

import (
	"context"
	"errors"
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

// TestAnalyzerACLDeniedLoopJunctionCrossDriveAndTOCTOUResilience 全面验证 analyzer 模块在：
//  1. 扫描包含 ACL 拒绝访问目录、自指回环联接、互指死循环联接与跨盘系统保护联接的目录树；
//  2. 直接以 ACL 拒绝访问目录或联接点作为 Analyze 根路径；
//  3. DeleteItem 面对指向非白名单跨盘/外部目录的联接穿透请求；
//  4. DeleteItem 面对并发消失文件（TOCTOU ENOENT）与内含受限子目录的文件夹删除；
// 时的零 panic、零死锁、零协程泄漏与 100% 防穿透表现。
func TestAnalyzerACLDeniedLoopJunctionCrossDriveAndTOCTOUResilience(t *testing.T) {
	sandbox := t.TempDir()
	scanRoot := filepath.Join(sandbox, "MockDriveC")
	dirNormal := filepath.Join(scanRoot, "Downloads")
	dirACL := filepath.Join(scanRoot, "SystemServiceLocked")
	dirComposite := filepath.Join(scanRoot, "MixedWorkspace")
	dirCompositeACL := filepath.Join(dirComposite, "RestrictedInner")
	externalUnprotected := filepath.Join(sandbox, "ExternalDriveData")

	for _, d := range []string{dirNormal, dirACL, dirCompositeACL, externalUnprotected} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	normalBig := filepath.Join(dirNormal, "installer.iso")
	vanishTarget := filepath.Join(dirNormal, "ephemeral.tmp")
	compReadable := filepath.Join(dirComposite, "build_cache.bin")
	compVanish := filepath.Join(dirComposite, "gone_mid_walk.bin")
	compLockedSecret := filepath.Join(dirCompositeACL, "protected_by_acl.dat")
	aclSecret := filepath.Join(dirACL, "svi_shadow.dat")
	externalFile := filepath.Join(externalUnprotected, "never_touch_me.vhd")

	mustCreateSizedFile(t, normalBig, 800_000)
	mustCreateSizedFile(t, vanishTarget, 200_000)
	mustCreateSizedFile(t, compReadable, 150_000)
	mustCreateSizedFile(t, compVanish, 50_000)
	mustCreateSizedFile(t, compLockedSecret, 400_000)
	mustCreateSizedFile(t, aclSecret, 2_000_000)
	mustCreateSizedFile(t, externalFile, 5_000_000)

	// 施加真实 NTFS ACL 拒绝访问权限
	applyAnalyzerACLDeny(t, dirACL)
	applyAnalyzerACLDeny(t, dirCompositeACL)

	// 构造：
	// (a) 自指祖先回环联接（Downloads\loop_root -> scanRoot）
	loopRoot := filepath.Join(dirNormal, "loop_root")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", loopRoot, scanRoot).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(loopRoot)

	// (b) 互指死循环联接（cycleA <-> cycleB）
	cycleA := filepath.Join(scanRoot, "cycleA")
	cycleB := filepath.Join(scanRoot, "cycleB")
	_ = os.MkdirAll(cycleB, 0o755)
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", cycleA, cycleB).CombinedOutput(); err == nil {
		defer os.Remove(cycleA)
		_ = os.Remove(cycleB)
		if _, err2 := exec.Command("cmd.exe", "/c", "mklink", "/J", cycleB, cycleA).CombinedOutput(); err2 == nil {
			defer os.Remove(cycleB)
		}
	}

	// (c) 跨盘指向 C:\Windows\System32 与指向外部非白名单目录 externalUnprotected 的联接
	juncSys32 := filepath.Join(scanRoot, "junc_sys32")
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncSys32, `C:\Windows\System32`).CombinedOutput(); err == nil {
		defer os.Remove(juncSys32)
	}
	juncExternal := filepath.Join(scanRoot, "junc_external")
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncExternal, externalUnprotected).CombinedOutput(); err != nil {
		t.Fatalf("mklink juncExternal: %v", err)
	}
	defer os.Remove(juncExternal)

	goroutinesBefore := runtime.NumGoroutine()
	eng := NewEngine()

	// 1. 并发全树扫描：必须零死锁并在几秒内收敛，严格排除 ACL 目录与所有联接点
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep, err := eng.Analyze(ctx, scanRoot, nil)
	if err != nil {
		t.Fatalf("Analyze failed on tree with ACL & loop junctions: %v", err)
	}
	const wantBytes = 800_000 + 200_000 + 150_000 + 50_000
	if rep.TotalScanBytes != wantBytes {
		t.Fatalf("expected TotalScanBytes == %d (excluding ACL & junctions), got %d", wantBytes, rep.TotalScanBytes)
	}

	// 2. 直接对无权限目录本身调用 Analyze：验证 workStack 根读取失败时正常唤醒所有 Worker 退出，零死锁！
	aclRep, aclErr := eng.Analyze(ctx, dirACL, nil)
	if aclErr != nil {
		t.Fatalf("Analyze directly on ACL-denied root should safely return empty report without deadlock, got err=%v", aclErr)
	}
	if aclRep.TotalScanBytes != 0 {
		t.Errorf("expected 0 bytes for ACL-denied root, got %d", aclRep.TotalScanBytes)
	}

	// 3. 直接以联接点或死循环联接作为 Analyze 根目录：必须立即被拦截！
	if _, jErr := eng.Analyze(ctx, juncExternal, nil); !errors.Is(jErr, ErrReparsePointProtected) {
		t.Fatalf("expected Analyze on junction root to return ErrReparsePointProtected, got %v", jErr)
	}
	if _, lErr := eng.Analyze(ctx, cycleA, nil); !errors.Is(lErr, safety.ErrReparseLoopOrUnresolvable) && !errors.Is(lErr, ErrReparsePointProtected) {
		t.Fatalf("expected Analyze on circular junction root to be blocked, got %v", lErr)
	}

	// 重新扫描 scanRoot 恢复快照以测试 DeleteItem 边界
	if _, err := eng.Analyze(ctx, scanRoot, nil); err != nil {
		t.Fatalf("re-analyze scanRoot: %v", err)
	}

	// 4. DeleteItem 防穿透测试：尝试删除联接点本身 或 穿过联接点删除外部非白名单文件，必须 100% 阻断！
	for _, penetratePath := range []string{
		juncExternal,
		filepath.Join(juncExternal, "never_touch_me.vhd"),
		filepath.Join(juncSys32, "cmd.exe"),
	} {
		if _, dErr := eng.DeleteItem(ctx, DeleteItemRequest{
			TargetPath: penetratePath,
			DeleteMode: config.DeleteModePermanent,
			Confirmed:  true,
		}, nil); dErr == nil {
			t.Fatalf("SECURITY FAILURE: DeleteItem allowed junction penetration for %q", penetratePath)
		}
	}
	if _, err := os.Stat(externalFile); err != nil {
		t.Fatalf("SECURITY FAILURE: external file behind junction was deleted: %v", err)
	}

	// 5. DeleteItem 面对并发消失文件（TOCTOU ENOENT）：零崩溃、零虚增释放字节、自动从排行榜剔除！
	_ = os.Remove(vanishTarget)
	goneRes, goneErr := eng.DeleteItem(ctx, DeleteItemRequest{
		TargetPath: vanishTarget,
		DeleteMode: config.DeleteModePermanent,
		Confirmed:  true,
	}, nil)
	if goneErr != nil {
		t.Fatalf("expected concurrent ENOENT DeleteItem to complete gracefully, got %v", goneErr)
	}
	if goneRes.FreedBytes != 0 || goneRes.DeletedCount != 0 {
		t.Errorf("expected 0 freed bytes for vanished file, got %+v", goneRes)
	}

	// 6. DeleteItem 彻底删除混合目录（内含可读文件 + 并发消失文件 + ACL 拒绝访问子目录）：
	//    可读文件应被删除，ACL 子目录应安全跳过并记入审计日志，绝不崩溃！
	_ = os.Remove(compVanish)
	logMgr, _ := logger.NewManager(sandbox)
	sess, _ := logMgr.StartSession(logger.SessionOptions{Enabled: true, Trigger: "analyzer_mixed_acl", DeleteMode: "permanent"})

	mixRes, mixErr := eng.DeleteItem(ctx, DeleteItemRequest{
		TargetPath: dirComposite,
		DeleteMode: config.DeleteModePermanent,
		Confirmed:  true,
	}, sess)
	if mixErr != nil {
		t.Fatalf("DeleteItem on directory with ACL child failed: %v", mixErr)
	}
	if mixRes.DeletedCount != 1 || mixRes.FreedBytes != 150_000 || mixRes.SkippedCount < 1 {
		t.Fatalf("unexpected mixed directory delete result: %+v", mixRes)
	}

	// 7. 验证 FILETIME 极端边界时间戳（零值 1601-01-01 与远期年份）绝不溢出为负数
	if got := filetimeToUnixSeconds(0, 0); got != 0 {
		t.Errorf("expected filetimeToUnixSeconds(0,0) == 0, got %d", got)
	}
	if got := filetimeToUnixSeconds(0x7FFFFFFF, 0xFFFFFFFF); got <= 0 {
		t.Errorf("expected far-future FILETIME to convert without int64 overflow, got %d", got)
	}

	// 8. 验证无协程泄漏
	time.Sleep(30 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > goroutinesBefore+2 {
		t.Errorf("potential goroutine leak in analyzer: before=%d after=%d", goroutinesBefore, after)
	}
}

func applyAnalyzerACLDeny(t *testing.T, dirPath string) {
	t.Helper()
	cmd := exec.Command("icacls.exe", dirPath, "/deny", "*S-1-1-0:(OI)(CI)(RD,REA,WD,AD,DC)")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("icacls deny unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		_ = exec.Command("icacls.exe", dirPath, "/remove:d", "*S-1-1-0").Run()
		_ = exec.Command("icacls.exe", dirPath, "/reset", "/T", "/C").Run()
	})
}
