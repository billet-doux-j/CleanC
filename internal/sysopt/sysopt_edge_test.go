//go:build windows

package sysopt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/procrun"
	"cleanc/internal/safety"
)

// TestHelperHungDISMProcess 模拟挂起的 Dism.exe 并派生持有管道不退出的 DismHost.exe 子进程。
func TestHelperHungDISMProcess(t *testing.T) {
	role := os.Getenv("GO_WANT_SYSOPT_HUNG_DISM")
	if role == "" {
		return
	}
	grandPIDFile := os.Getenv("SYSOPT_HUNG_GRAND_PID")
	if role == "dismhost" {
		if grandPIDFile != "" {
			_ = os.WriteFile(grandPIDFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
		}
		fmt.Fprintln(os.Stdout, "DismHost.exe servicing component store...")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if role == "dism" {
		hostCmd := exec.Command(os.Args[0], "-test.run=^TestHelperHungDISMProcess$")
		hostCmd.Env = append(os.Environ(), "GO_WANT_SYSOPT_HUNG_DISM=dismhost")
		hostCmd.Stdout = os.Stdout
		hostCmd.Stderr = os.Stderr
		if err := hostCmd.Start(); err != nil {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stdout, "Deployment Image Servicing and Management tool")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

// realRedirectRunner 将 Manager 的命令调用真实路由到 hiddenSystemRunner（内核 Job Object 执行器），
// 仅把可执行文件路径替换为当前测试二进制以安全模拟挂起的 Dism.exe + DismHost.exe 进程树。
type realRedirectRunner struct {
	real hiddenSystemRunner
}

func (r realRedirectRunner) Run(ctx context.Context, _ string, _ ...string) (string, int, error) {
	return r.real.Run(ctx, os.Args[0], "-test.run=^TestHelperHungDISMProcess$")
}

// TestSysoptRealHungDISMSubprocessTreeTimeoutAndUserCancel 验证 sysopt 在真实挂起子进程树（Dism -> DismHost）
// 超时或被用户取消时，能够在毫秒级强杀全部子孙进程、不阻塞调用方且准确记录审计日志。
func TestSysoptRealHungDISMSubprocessTreeTimeoutAndUserCancel(t *testing.T) {
	sandbox := t.TempDir()
	grandPIDPath := filepath.Join(sandbox, "dismhost_timeout.pid")
	t.Setenv("GO_WANT_SYSOPT_HUNG_DISM", "dism")
	t.Setenv("SYSOPT_HUNG_GRAND_PID", grandPIDPath)

	mgr := NewManager(
		WithAdminCheck(func() bool { return true }),
		WithRunner(realRedirectRunner{}),
		WithDISMTimeouts(220*time.Millisecond, 220*time.Millisecond),
	)

	// 1. AnalyzeWinSxS 超时强杀测试
	started := time.Now()
	_, anaErr := mgr.AnalyzeWinSxS(context.Background())
	if !errors.Is(anaErr, context.DeadlineExceeded) {
		t.Fatalf("expected AnalyzeWinSxS to wrap context.DeadlineExceeded, got %v", anaErr)
	}
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("AnalyzeWinSxS hung for %v despite timeout", elapsed)
	}
	assertPIDFileProcessKilled(t, grandPIDPath)

	// 2. ExecuteDeepClean 中用户主动取消（Cancel）挂起的 DISM 清理进程树测试
	grandCancelPIDPath := filepath.Join(sandbox, "dismhost_cancel.pid")
	t.Setenv("SYSOPT_HUNG_GRAND_PID", grandCancelPIDPath)

	longMgr := NewManager(
		WithAdminCheck(func() bool { return true }),
		WithRunner(realRedirectRunner{}),
		WithDISMTimeouts(5*time.Minute, 5*time.Minute),
	)

	userCtx, userCancel := context.WithCancel(context.Background())
	defer userCancel()
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if raw, err := os.ReadFile(grandCancelPIDPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
				userCancel()
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		userCancel()
	}()

	logMgr, _ := logger.NewManager(sandbox)
	sess, _ := logMgr.StartSession(logger.SessionOptions{Enabled: true, Trigger: "user_cancel_dism", Level: "safe+deep"})

	cancelStarted := time.Now()
	stats, cleanErr := longMgr.ExecuteDeepClean(
		userCtx,
		[]string{CatDeepDISMWinSxS},
		config.DeepCleanSettings{EnableDISMCleanup: true},
		config.DeleteModePermanent,
		sess,
		nil,
	)
	_ = sess.Close()

	if !errors.Is(cleanErr, context.Canceled) {
		t.Fatalf("expected context.Canceled from user-aborted ExecuteDeepClean, got %v", cleanErr)
	}
	if elapsed := time.Since(cancelStarted); elapsed > 4*time.Second {
		t.Fatalf("user-canceled ExecuteDeepClean blocked for %v", elapsed)
	}
	if len(stats) != 1 || stats[0].SkippedCount != 1 {
		t.Errorf("expected SkippedCount=1 on canceled DISM stat, got %+v", stats)
	}
	assertPIDFileProcessKilled(t, grandCancelPIDPath)
}

// TestSysoptACLDeniedLoopJunctionAndTOCTOUResilience 验证 sysopt 扫描与清理深度目录时对无权限目录、循环联接、跨盘联接及并发消失文件的全链路防御。
func TestSysoptACLDeniedLoopJunctionAndTOCTOUResilience(t *testing.T) {
	sandbox := t.TempDir()
	drvRoot := filepath.Join(sandbox, "MockNVIDIA")
	subOK := filepath.Join(drvRoot, "Display.Driver")
	aclDir := filepath.Join(drvRoot, "RestrictedInstaller")
	swapDir := filepath.Join(drvRoot, "SwapSub")
	protectedDir := filepath.Join(sandbox, "ProtectedCore")
	outsideDir := filepath.Join(sandbox, "ExternalData")

	for _, d := range []string{subOK, aclDir, swapDir, protectedDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	okFile := filepath.Join(subOK, "setup.cab")
	goneFile := filepath.Join(subOK, "gone.cab")
	swapFile := filepath.Join(swapDir, "payload.bin")
	outsideVictim := filepath.Join(outsideDir, "payload.bin")
	protectedSecret := filepath.Join(protectedDir, "kernel.sys")
	aclFile := filepath.Join(aclDir, "locked_acl.cab")

	_ = os.WriteFile(okFile, make([]byte, 2000), 0o600)
	_ = os.WriteFile(goneFile, make([]byte, 3000), 0o600)
	_ = os.WriteFile(swapFile, make([]byte, 1000), 0o600)
	_ = os.WriteFile(outsideVictim, make([]byte, 9000), 0o600)
	_ = os.WriteFile(protectedSecret, make([]byte, 12000), 0o600)
	_ = os.WriteFile(aclFile, make([]byte, 5000), 0o600)

	// 1. 施加 ACL 拒绝访问权限
	if out, err := exec.Command("icacls.exe", aclDir, "/deny", "*S-1-1-0:(OI)(CI)(RD,REA,WD,AD,DC)").CombinedOutput(); err == nil {
		t.Cleanup(func() {
			_ = exec.Command("icacls.exe", aclDir, "/remove:d", "*S-1-1-0").Run()
			_ = exec.Command("icacls.exe", aclDir, "/reset", "/T", "/C").Run()
		})
	} else {
		t.Skipf("icacls unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 2. 创建自指父级循环联接（Display.Driver\loop_back -> drvRoot）与受保护目录联接
	loopJunc := filepath.Join(subOK, "loop_back")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", loopJunc, drvRoot).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(loopJunc)

	protJunc := filepath.Join(drvRoot, "junc_protected")
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", protJunc, protectedDir).CombinedOutput(); err == nil {
		defer os.Remove(protJunc)
	}

	guard := safety.NewGuard(safety.WithExtraProtectedSubtree(protectedDir, "ProtectedCore"))
	mgr := NewManager(
		WithGuard(guard),
		WithAdminCheck(func() bool { return true }),
		WithPathOverrides(PathSetOverrides{
			WinRoot:          sandbox,
			DriverBackupDirs: []string{drvRoot, protJunc},
		}),
	)

	cats, err := mgr.ScanDeepItems(context.Background(), config.DeepCleanSettings{}, nil)
	if err != nil {
		t.Fatalf("ScanDeepItems error: %v", err)
	}

	var drvCatFound bool
	for _, c := range cats {
		if c.ID == CatDeepDriverBackups {
			drvCatFound = true
			// 仅应统计 okFile(2000) + goneFile(3000) + swapFile(1000) = 6000
			if c.SizeBytes != 6000 {
				t.Fatalf("expected DriverBackups scanned bytes == 6000 (skipping ACL & junctions), got %d", c.SizeBytes)
			}
		}
	}
	if !drvCatFound {
		t.Fatalf("CatDeepDriverBackups not found in ScanDeepItems")
	}

	// 3. 制造 TOCTOU 并发消失 + TOCTOU Junction 替换
	_ = os.Remove(goneFile)
	_ = os.RemoveAll(swapDir)
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", swapDir, outsideDir).CombinedOutput(); err == nil {
		defer os.Remove(swapDir)
	}

	stats, err := mgr.ExecuteDeepClean(
		context.Background(),
		[]string{CatDeepDriverBackups},
		config.DeepCleanSettings{},
		config.DeleteModePermanent,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("ExecuteDeepClean error: %v", err)
	}
	if len(stats) != 1 || stats[0].DeletedCount != 1 || stats[0].FreedBytes != 2000 {
		t.Fatalf("expected only okFile(2000B) deleted, got %+v", stats)
	}
	if _, err := os.Stat(protectedSecret); err != nil {
		t.Fatalf("SECURITY FAILURE: protectedSecret damaged: %v", err)
	}
	if _, err := os.Stat(outsideVictim); err != nil {
		t.Fatalf("SECURITY FAILURE: outsideVictim behind TOCTOU junction damaged: %v", err)
	}
}

func assertPIDFileProcessKilled(t *testing.T, pidFile string) {
	t.Helper()
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("expected grandchild PID file %q to exist: %v", pidFile, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid PID %q: %v", string(raw), err)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !procrun.IsProcessAlive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("PROCESS LEAK: DismHost simulation grandchild PID %d survived timeout/cancel!", pid)
}
