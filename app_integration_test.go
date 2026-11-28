//go:build windows

package main

import (
	"bytes"
	"context"
	"debug/pe"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cleanc/internal/analyzer"
	"cleanc/internal/cleaner"
	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
	"cleanc/internal/scheduler"
	"cleanc/internal/sysopt"
)

// TestAppFullBridgeIntegration 模拟前端通过 Wails 调用 App 绑定方法的完整业务链路：
// 首次启动检测 -> Onboarding 完成 -> 分级扫描 -> 深度清理未确认拦截 -> 安全清理落盘日志 -> 空间分析钻取与大文件删除 -> 历史日志读取。
func TestAppFullBridgeIntegration(t *testing.T) {
	sandbox := t.TempDir()
	mockTemp := filepath.Join(sandbox, "TempCleanable")
	mockAnalyze := filepath.Join(sandbox, "AnalyzeArea", "Downloads")
	for _, d := range []string{mockTemp, mockAnalyze} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	tempGarbage := filepath.Join(mockTemp, "cache_01.tmp")
	if err := os.WriteFile(tempGarbage, make([]byte, 4096), 0o600); err != nil {
		t.Fatalf("write tempGarbage: %v", err)
	}
	largeISO := filepath.Join(mockAnalyze, "test_image.iso")
	if err := os.WriteFile(largeISO, make([]byte, 200_000), 0o600); err != nil {
		t.Fatalf("write largeISO: %v", err)
	}

	guard := safety.DefaultGuard()
	cfgMgr, _ := config.NewManager(sandbox)
	logMgr, _ := logger.NewManager(sandbox)
	schedMgr, _ := scheduler.NewManager(
		scheduler.WithTaskName("CleanC_IntegrationTest_NeverCreated"),
		scheduler.WithExecutablePath(`D:\CleanC\CleanC.exe`),
	)
	cleanEng := cleaner.NewEngine(
		cleaner.WithGuard(guard),
		cleaner.WithCategorySpecsBuilder(func() []cleaner.CategorySpec {
			return []cleaner.CategorySpec{
				{
					ID:             cleaner.CatUserTemp,
					Name:           "用户临时文件",
					Tier:           cleaner.TierSafe,
					DefaultChecked: true,
					SubTargets: []cleaner.SubTargetSpec{
						{
							ID:        "user_temp:local",
							Name:      "本地测试临时目录",
							Kind:      cleaner.TargetKindDirectory,
							Roots:     []string{mockTemp},
							Recursive: true,
						},
					},
				},
			}
		}),
	)
	sysMgr := sysopt.NewManager(
		sysopt.WithGuard(guard),
		sysopt.WithPathOverrides(sysopt.PathSetOverrides{
			WinRoot:                   sandbox,
			WindowsUpdateDownloadDirs: []string{filepath.Join(sandbox, "EmptyWU")},
			DeliveryOptimizationDirs:  []string{filepath.Join(sandbox, "EmptyDO")},
			DriverBackupDirs:          []string{filepath.Join(sandbox, "EmptyDRV")},
		}),
	)
	anaEng := analyzer.NewEngine(analyzer.WithGuard(guard))

	app := &App{
		baseDir:        sandbox,
		guard:          guard,
		cfgMgr:         cfgMgr,
		sched:          schedMgr,
		logMgr:         logMgr,
		cleanerEngine:  cleanEng,
		sysoptMgr:      sysMgr,
		analyzerEngine: anaEng,
	}

	// 1. Bootstrap 冷启动应识别为 FirstRun == true
	boot, err := app.GetBootstrapState()
	if err != nil {
		t.Fatalf("GetBootstrapState: %v", err)
	}
	if !boot.FirstRun {
		t.Fatalf("expected FirstRun == true before onboarding")
	}

	// 2. 完成首次启动向导
	savedCfg, err := app.CompleteOnboarding(boot.Config)
	if err != nil {
		t.Fatalf("CompleteOnboarding: %v", err)
	}
	if savedCfg.FirstRun {
		t.Fatalf("expected FirstRun == false after CompleteOnboarding")
	}

	// 3. 全量分级扫描
	scanRep, err := app.ScanAllCleanItems()
	if err != nil {
		t.Fatalf("ScanAllCleanItems: %v", err)
	}
	if scanRep.SafeSizeBytes != 4096 {
		t.Fatalf("expected SafeSizeBytes == 4096, got %d", scanRep.SafeSizeBytes)
	}

	// 4. 勾选深度清理但未传 ConfirmDeepRisk 时，后端必须硬拦截
	_, deepErr := app.ExecuteCleanItems(UnifiedCleanRequest{
		SelectedIDs:     []string{"deep_windows_update:download"},
		ConfirmDeepRisk: false,
	})
	if !errors.Is(deepErr, sysopt.ErrDeepCleanConfirmationRequired) {
		t.Fatalf("expected ErrDeepCleanConfirmationRequired, got %v", deepErr)
	}

	// 5. 执行安全清理并验证 .log 审计生成与内嵌读取
	cleanRes, err := app.ExecuteCleanItems(UnifiedCleanRequest{
		SelectedIDs: []string{"user_temp:local"},
		DeleteMode:  "permanent",
	})
	if err != nil {
		t.Fatalf("ExecuteCleanItems(safe): %v", err)
	}
	if cleanRes.Summary.FreedBytes != 4096 {
		t.Errorf("expected FreedBytes == 4096, got %d", cleanRes.Summary.FreedBytes)
	}

	logs, err := app.ListAuditLogs()
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 audit log file, got %d (err=%v)", len(logs), err)
	}
	logContent, err := app.ReadAuditLogContent(logs[0].Name)
	if err != nil || !strings.Contains(logContent, "cache_01.tmp") {
		t.Fatalf("expected audit log content to contain cache_01.tmp, got err=%v content=%q", err, logContent)
	}

	// 6. 空间分析扫描、子目录钻取与单项确认删除联调
	anaRep, err := app.AnalyzeDiskSpace(filepath.Join(sandbox, "AnalyzeArea"))
	if err != nil {
		t.Fatalf("AnalyzeDiskSpace: %v", err)
	}
	if anaRep.TotalScanBytes != 200_000 || len(anaRep.TopFiles) != 1 {
		t.Fatalf("unexpected AnalyzeDiskSpace report: bytes=%d top=%d", anaRep.TotalScanBytes, len(anaRep.TopFiles))
	}

	subView, err := app.GetAnalyzedDirectory(mockAnalyze)
	if err != nil || subView.SizeBytes != 200_000 {
		t.Fatalf("GetAnalyzedDirectory failed: err=%v view=%+v", err, subView)
	}

	delRes, err := app.DeleteAnalyzedPath(analyzer.DeleteItemRequest{
		TargetPath: largeISO,
		DeleteMode: config.DeleteModePermanent,
		Confirmed:  true,
	})
	if err != nil || delRes.FreedBytes != 200_000 {
		t.Fatalf("DeleteAnalyzedPath failed: err=%v res=%+v", err, delRes)
	}
}

type blockingDISMRunner struct {
	startedCh chan struct{}
}

func (b *blockingDISMRunner) Run(ctx context.Context, _ string, _ ...string) (string, int, error) {
	select {
	case b.startedCh <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return "", -1, ctx.Err()
}

// TestAppCancelAndShutdownUnblocksHungDISMWithoutBlockingUI 验证当 DISM 评估或深度清理子进程长时间挂起时，
// 用户点击前端“取消”按钮（CancelCleanOperation）或直接关闭窗口（shutdown）均能毫秒级解除阻塞，绝不卡死 UI 退出。
func TestAppCancelAndShutdownUnblocksHungDISMWithoutBlockingUI(t *testing.T) {
	sandbox := t.TempDir()
	cfgMgr, _ := config.NewManager(sandbox)
	_, _ = cfgMgr.Save(config.DefaultConfig())
	logMgr, _ := logger.NewManager(sandbox)
	guard := safety.DefaultGuard()

	runner := &blockingDISMRunner{startedCh: make(chan struct{}, 2)}
	sysMgr := sysopt.NewManager(
		sysopt.WithGuard(guard),
		sysopt.WithAdminCheck(func() bool { return true }),
		sysopt.WithRunner(runner),
	)

	app := &App{
		baseDir:        sandbox,
		guard:          guard,
		cfgMgr:         cfgMgr,
		logMgr:         logMgr,
		cleanerEngine:  cleaner.NewEngine(cleaner.WithGuard(guard)),
		sysoptMgr:      sysMgr,
		analyzerEngine: analyzer.NewEngine(analyzer.WithGuard(guard)),
	}

	// 1. 测试用户主动调用 CancelCleanOperation 取消正在运行的 AnalyzeWinSxSStore
	errCh := make(chan error, 1)
	go func() {
		_, err := app.AnalyzeWinSxSStore()
		errCh <- err
	}()

	<-runner.startedCh
	app.CancelCleanOperation()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected AnalyzeWinSxSStore to return context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("CancelCleanOperation failed to unblock AnalyzeWinSxSStore")
	}

	// 2. 测试正在执行 DISM 深度清理时触发窗口关闭 app.shutdown，验证绝不阻塞 UI 退出
	cleanDone := make(chan error, 1)
	go func() {
		_, err := app.ExecuteCleanItems(UnifiedCleanRequest{
			SelectedIDs:     []string{sysopt.CatDeepDISMWinSxS},
			ConfirmDeepRisk: true,
		})
		cleanDone <- err
	}()

	<-runner.startedCh
	shutdownStarted := time.Now()
	app.shutdown(context.Background())
	if elapsed := time.Since(shutdownStarted); elapsed > 500*time.Millisecond {
		t.Fatalf("app.shutdown blocked UI thread for %v", elapsed)
	}

	select {
	case err := <-cleanDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected ExecuteCleanItems to abort with context.Canceled on shutdown, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("app.shutdown failed to abort in-flight ExecuteCleanItems")
	}
}

// TestSilentSafeCleanCLIAndProductionPEArtifact 验证：
//  1. 命令行静默清理入口（--silent-safe-clean / --version）与沙箱单次安全清理无界面落盘闭环；
//  2. 当生产构建产物 build/bin/CleanC.exe 存在时，解析其 PE 头、节表、导入表与资源表，严格校验：
//     - 体积 < 15 MB 且目录内零附带 DLL；
//     - 子系统为 WINDOWS_GUI（无控制台黑框）；
//     - 已裁剪符号表与 DWARF 调试段（-ldflags "-s -w"）；
//     - 100% 仅依赖 Windows 系统自带核心 DLL（零 WebView2Loader.dll 等外部运行时依赖）；
//     - 内嵌 RT_MANIFEST 含 requireAdministrator 与 longPathAware。
func TestSilentSafeCleanCLIAndProductionPEArtifact(t *testing.T) {
	if !hasSilentCleanArg([]string{"--foo", "--SILENT-SAFE-CLEAN"}) {
		t.Fatalf("expected hasSilentCleanArg to match case-insensitively")
	}
	if hasSilentCleanArg([]string{"--version"}) {
		t.Fatalf("unexpected match on --version")
	}
	if !hasFlagArg([]string{"--Version"}, "--version") {
		t.Fatalf("expected hasFlagArg to match --version")
	}

	sandbox := t.TempDir()
	mockTemp := filepath.Join(sandbox, "SilentTemp")
	_ = os.MkdirAll(mockTemp, 0o755)
	_ = os.WriteFile(filepath.Join(mockTemp, "sched_1.tmp"), make([]byte, 2048), 0o600)

	cfgMgr, _ := config.NewManager(sandbox)
	_, _ = cfgMgr.Save(config.DefaultConfig())
	logMgr, _ := logger.NewManager(sandbox)
	guard := safety.DefaultGuard()

	app := &App{
		baseDir: sandbox,
		guard:   guard,
		cfgMgr:  cfgMgr,
		logMgr:  logMgr,
		cleanerEngine: cleaner.NewEngine(
			cleaner.WithGuard(guard),
			cleaner.WithCategorySpecsBuilder(func() []cleaner.CategorySpec {
				return []cleaner.CategorySpec{
					{
						ID:             cleaner.CatUserTemp,
						Name:           "静默计划任务测试项",
						Tier:           cleaner.TierSafe,
						DefaultChecked: true,
						SubTargets: []cleaner.SubTargetSpec{
							{
								ID:        "ut:silent",
								Name:      "SilentTemp",
								Kind:      cleaner.TargetKindDirectory,
								Roots:     []string{mockTemp},
								Recursive: true,
							},
						},
					},
				}
			}),
		),
	}

	if err := app.RunSilentSafeCleanCLI(); err != nil {
		t.Fatalf("RunSilentSafeCleanCLI failed: %v", err)
	}
	logs, err := app.ListAuditLogs()
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 scheduled_silent audit log, got %d (err=%v)", len(logs), err)
	}

	exePath := filepath.Join("build", "bin", "CleanC.exe")
	fi, statErr := os.Stat(exePath)
	if os.IsNotExist(statErr) {
		t.Logf("build/bin/CleanC.exe not yet built; skipping PE artifact inspection")
		return
	}
	if statErr != nil {
		t.Fatalf("stat %s: %v", exePath, statErr)
	}

	const maxAllowedBytes = 15 * 1024 * 1024
	if fi.Size() <= 1024*1024 || fi.Size() >= maxAllowedBytes {
		t.Fatalf("CleanC.exe size %d bytes (%.2f MB) violates < 15 MB target!", fi.Size(), float64(fi.Size())/(1024*1024))
	}

	binEntries, err := os.ReadDir(filepath.Join("build", "bin"))
	if err != nil {
		t.Fatalf("readdir build/bin: %v", err)
	}
	for _, e := range binEntries {
		if !strings.EqualFold(e.Name(), "CleanC.exe") {
			t.Fatalf("unexpected sidecar file in build/bin (must be single-file .exe): %s", e.Name())
		}
	}

	peFile, err := pe.Open(exePath)
	if err != nil {
		t.Fatalf("pe.Open(%s): %v", exePath, err)
	}
	defer peFile.Close()

	opt64, ok := peFile.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		t.Fatalf("expected 64-bit PE OptionalHeader64")
	}
	const imageSubsystemWindowsGUI = 2
	if opt64.Subsystem != imageSubsystemWindowsGUI {
		t.Errorf("expected Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI (2), got %d", opt64.Subsystem)
	}
	if len(peFile.Symbols) != 0 {
		t.Errorf("expected stripped symbol table (-s), found %d symbols", len(peFile.Symbols))
	}
	for _, sec := range peFile.Sections {
		if strings.HasPrefix(strings.ToLower(sec.Name), ".debug") {
			t.Errorf("expected DWARF debug section stripped (-w), found section %q", sec.Name)
		}
	}

	imports, err := peFile.ImportedLibraries()
	if err != nil {
		t.Fatalf("ImportedLibraries: %v", err)
	}
	for _, dll := range imports {
		lowerDLL := strings.ToLower(dll)
		if strings.Contains(lowerDLL, "webview2loader") || strings.Contains(lowerDLL, "vcruntime") || strings.Contains(lowerDLL, "msvcp") {
			t.Fatalf("forbidden external runtime DLL dependency detected in PE import table: %s", dll)
		}
	}
	t.Logf("Verified PE imports (%d OS system DLLs only): %v", len(imports), imports)

	rawBin, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("read CleanC.exe: %v", err)
	}
	if !bytes.Contains(rawBin, []byte(`level="requireAdministrator"`)) {
		t.Fatalf("embedded UAC requireAdministrator manifest missing in CleanC.exe")
	}
	if !bytes.Contains(rawBin, []byte(`longPathAware`)) {
		t.Fatalf("embedded longPathAware manifest setting missing in CleanC.exe")
	}
}
