//go:build windows

package sysopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"cleanc/internal/cleaner"
	"cleanc/internal/config"
	"cleanc/internal/logger"

	"golang.org/x/sys/windows"
)

type recordedSysCall struct {
	exe  string
	args []string
}

type mockSysRunner struct {
	calls []recordedSysCall
	delay time.Duration
	out   string
	code  int
	err   error
}

func (m *mockSysRunner) Run(ctx context.Context, exe string, args ...string) (string, int, error) {
	cp := append([]string(nil), args...)
	m.calls = append(m.calls, recordedSysCall{exe: exe, args: cp})
	if m.delay > 0 {
		select {
		case <-ctx.Done():
			return "aborted due to timeout", -1, ctx.Err()
		case <-time.After(m.delay):
		}
	}
	return m.out, m.code, m.err
}

type mockServiceCtrl struct {
	events     []string
	wasRunning map[string]bool
}

func (s *mockServiceCtrl) StopIfRunning(_ context.Context, name string) (bool, error) {
	s.events = append(s.events, "STOP:"+name)
	return s.wasRunning[name], nil
}

func (s *mockServiceCtrl) StartService(_ context.Context, name string) error {
	s.events = append(s.events, "START:"+name)
	return nil
}

func TestDeepCleanSettingsSwitchFilteringAndDefaults(t *testing.T) {
	sandbox := t.TempDir()
	mgr := NewManager(
		WithPathOverrides(PathSetOverrides{
			WinRoot:                   sandbox,
			WindowsUpdateDownloadDirs: []string{filepath.Join(sandbox, "WU")},
			DeliveryOptimizationDirs:  []string{filepath.Join(sandbox, "DO")},
			DriverBackupDirs:          []string{filepath.Join(sandbox, "DRV")},
		}),
		WithHiberfilProbe(`C:\hiberfil.sys`, func(string) (bool, int64) {
			return true, 6 * 1024 * 1024 * 1024
		}),
	)

	// 1. 全部开启时应返回 5 个深度清理分类，且全部 DefaultChecked == false, Tier == TierDeep
	allOn, err := mgr.ScanDeepItems(context.Background(), config.DeepCleanSettings{
		EnableWindowsUpdateCleanup: true,
		EnableDISMCleanup:          true,
		EnableHibernationManager:   true,
	}, nil)
	if err != nil {
		t.Fatalf("ScanDeepItems(allOn) error: %v", err)
	}
	if len(allOn) != 5 {
		t.Fatalf("expected 5 deep categories when all switches on, got %d", len(allOn))
	}
	for _, cat := range allOn {
		if cat.Tier != cleaner.TierDeep {
			t.Errorf("category %s expected TierDeep, got %s", cat.ID, cat.Tier)
		}
		if cat.DefaultChecked {
			t.Errorf("SECURITY FAILURE: deep category %s must have DefaultChecked == false", cat.ID)
		}
	}

	// 2. 关闭三项可选高级开关时，仅返回传递优化缓存与驱动备份残留 2 项
	switchedOff, err := mgr.ScanDeepItems(context.Background(), config.DeepCleanSettings{
		EnableWindowsUpdateCleanup: false,
		EnableDISMCleanup:          false,
		EnableHibernationManager:   false,
	}, nil)
	if err != nil {
		t.Fatalf("ScanDeepItems(switchedOff) error: %v", err)
	}
	if len(switchedOff) != 2 {
		t.Fatalf("expected 2 fixed deep categories when optional 3 are disabled, got %d", len(switchedOff))
	}
	if switchedOff[0].ID != CatDeepDeliveryOpt || switchedOff[1].ID != CatDeepDriverBackups {
		t.Errorf("unexpected remaining categories: %s, %s", switchedOff[0].ID, switchedOff[1].ID)
	}
}

func TestWindowsUpdateCleanStopsRestoresServiceAndSkipsLocked(t *testing.T) {
	sandbox := t.TempDir()
	wuDir := filepath.Join(sandbox, "SoftwareDistribution", "Download")
	subDir := filepath.Join(wuDir, "pkg_1")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	unlocked := filepath.Join(subDir, "kb5001.cab")
	locked := filepath.Join(wuDir, "downloading.esd")
	if err := os.WriteFile(unlocked, make([]byte, 4096), 0o600); err != nil {
		t.Fatalf("write unlocked: %v", err)
	}
	if err := os.WriteFile(locked, make([]byte, 8192), 0o600); err != nil {
		t.Fatalf("write locked: %v", err)
	}

	// 独占锁定 downloading.esd
	ptr, _ := windows.UTF16PtrFromString(locked)
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile lock: %v", err)
	}
	defer windows.CloseHandle(h)

	svcMock := &mockServiceCtrl{wasRunning: map[string]bool{"wuauserv": true}}
	mgr := NewManager(
		WithAdminCheck(func() bool { return true }),
		WithServiceController(svcMock),
		WithPathOverrides(PathSetOverrides{
			WinRoot:                   sandbox,
			WindowsUpdateDownloadDirs: []string{wuDir},
		}),
	)

	logMgr, _ := logger.NewManager(sandbox)
	sess, _ := logMgr.StartSession(logger.SessionOptions{
		Enabled:    true,
		Trigger:    "unit_test",
		DeleteMode: "permanent",
		Level:      "safe+deep",
		IsAdmin:    true,
	})

	stats, err := mgr.ExecuteDeepClean(
		context.Background(),
		[]string{CatDeepWindowsUpdate},
		config.DeepCleanSettings{EnableWindowsUpdateCleanup: true},
		config.DeleteModePermanent,
		sess,
		nil,
	)
	summary := sess.Close()

	if err != nil {
		t.Fatalf("ExecuteDeepClean error: %v", err)
	}
	if len(stats) != 1 || stats[0].DeletedCount != 1 || stats[0].SkippedCount != 1 || stats[0].FreedBytes != 4096 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	wantSvcEvents := []string{"STOP:wuauserv", "START:wuauserv"}
	if !reflect.DeepEqual(svcMock.events, wantSvcEvents) {
		t.Fatalf("expected service lifecycle %v, got %v", wantSvcEvents, svcMock.events)
	}
	if summary.DeletedCount != 1 || summary.SkippedCount != 1 {
		t.Errorf("unexpected audit summary: %+v", summary)
	}
}

func TestHibernationPowercfgOnOffAndAdminGuard(t *testing.T) {
	runner := &mockSysRunner{}
	hibEnabled := true

	// 1. 非管理员权限必须拦截
	nonAdminMgr := NewManager(
		WithAdminCheck(func() bool { return false }),
		WithRunner(runner),
	)
	if _, err := nonAdminMgr.SetHibernation(context.Background(), false); !errors.Is(err, ErrAdminRequired) {
		t.Fatalf("expected ErrAdminRequired when non-admin, got %v", err)
	}

	// 2. 管理员执行关闭与恢复休眠，验证 System32\powercfg.exe 绝对路径与参数、释放空间计算
	adminMgr := NewManager(
		WithAdminCheck(func() bool { return true }),
		WithRunner(runner),
		WithHiberfilProbe(`C:\hiberfil.sys`, func(string) (bool, int64) {
			if hibEnabled {
				return true, 6 * 1024 * 1024 * 1024
			}
			return false, 0
		}),
	)

	// 模拟执行命令后 hiberfil.sys 消失
	origRun := runner
	customRunner := &funcRunner{fn: func(_ context.Context, exe string, args ...string) (string, int, error) {
		origRun.calls = append(origRun.calls, recordedSysCall{exe: exe, args: args})
		if len(args) == 2 && args[0] == "-h" && args[1] == "off" {
			hibEnabled = false
		} else if len(args) == 2 && args[0] == "-h" && args[1] == "on" {
			hibEnabled = true
		}
		return "", 0, nil
	}}
	adminMgr.runner = customRunner

	offRes, err := adminMgr.SetHibernation(context.Background(), false)
	if err != nil {
		t.Fatalf("SetHibernation(false) error: %v", err)
	}
	if offRes.FreedBytes != 6*1024*1024*1024 {
		t.Errorf("expected FreedBytes == 6GB, got %d", offRes.FreedBytes)
	}
	if len(origRun.calls) != 1 || !strings.HasSuffix(strings.ToLower(origRun.calls[0].exe), `\system32\powercfg.exe`) {
		t.Fatalf("expected System32\\powercfg.exe, got %+v", origRun.calls)
	}
	if !reflect.DeepEqual(origRun.calls[0].args, []string{"-h", "off"}) {
		t.Errorf("unexpected powercfg off args: %v", origRun.calls[0].args)
	}

	onRes, err := adminMgr.SetHibernation(context.Background(), true)
	if err != nil {
		t.Fatalf("SetHibernation(true) error: %v", err)
	}
	if !onRes.Status.FileExists || onRes.Status.SizeBytes != 6*1024*1024*1024 {
		t.Errorf("expected hibernation file restored after -h on, got %+v", onRes.Status)
	}
}

func TestDISMArgumentsAndTimeoutProtection(t *testing.T) {
	// 1. 正常调用参数校验
	fastRunner := &mockSysRunner{out: "The operation completed successfully."}
	mgr := NewManager(
		WithAdminCheck(func() bool { return true }),
		WithRunner(fastRunner),
	)
	_, _, err := mgr.RunDISMComponentCleanup(context.Background())
	if err != nil {
		t.Fatalf("RunDISMComponentCleanup error: %v", err)
	}
	wantArgs := []string{"/Online", "/Cleanup-Image", "/StartComponentCleanup", "/NoRestart"}
	if len(fastRunner.calls) != 1 || !reflect.DeepEqual(fastRunner.calls[0].args, wantArgs) {
		t.Fatalf("unexpected DISM args: %+v", fastRunner.calls)
	}
	if !strings.HasSuffix(strings.ToLower(fastRunner.calls[0].exe), `\system32\dism.exe`) {
		t.Errorf("expected System32\\Dism.exe, got %q", fastRunner.calls[0].exe)
	}

	// 2. 超时边界校验（60ms 超时拦截 2s 慢进程，且 ExecuteDeepClean 安全记入日志不崩溃）
	slowRunner := &mockSysRunner{delay: 2 * time.Second}
	timeoutMgr := NewManager(
		WithAdminCheck(func() bool { return true }),
		WithRunner(slowRunner),
		WithDISMTimeouts(60*time.Millisecond, 60*time.Millisecond),
	)

	sandbox := t.TempDir()
	logMgr, _ := logger.NewManager(sandbox)
	sess, _ := logMgr.StartSession(logger.SessionOptions{Enabled: true, Trigger: "timeout_test", Level: "safe+deep"})

	stats, execErr := timeoutMgr.ExecuteDeepClean(
		context.Background(),
		[]string{CatDeepDISMWinSxS},
		config.DeepCleanSettings{EnableDISMCleanup: true},
		config.DeleteModePermanent,
		sess,
		nil,
	)
	summary := sess.Close()
	if execErr != nil {
		t.Fatalf("expected DISM timeout to be safely recorded without crashing ExecuteDeepClean, got %v", execErr)
	}
	if len(stats) != 1 || stats[0].SkippedCount != 1 {
		t.Fatalf("expected DISM timeout to record SkippedCount=1, got %+v", stats)
	}
	logData, _ := os.ReadFile(summary.LogFilePath)
	if !strings.Contains(string(logData), "SYS_SKIP") {
		t.Errorf("expected SYS_SKIP in audit log on DISM timeout, got:\n%s", string(logData))
	}
}

func TestRealHostHibernationProbeSmoke(t *testing.T) {
	mgr := NewManager()
	st := mgr.GetHibernationStatus()
	if st.HiberfilPath != `C:\hiberfil.sys` {
		t.Errorf("unexpected HiberfilPath: %q", st.HiberfilPath)
	}
	if st.SizeBytes < 0 {
		t.Errorf("unexpected negative SizeBytes: %d", st.SizeBytes)
	}
	t.Logf("Host hibernation status: enabled=%t fileExists=%t size=%s", st.Enabled, st.FileExists, st.SizeHuman)
}

type funcRunner struct {
	fn func(ctx context.Context, exe string, args ...string) (string, int, error)
}

func (f *funcRunner) Run(ctx context.Context, exe string, args ...string) (string, int, error) {
	return f.fn(ctx, exe, args...)
}
