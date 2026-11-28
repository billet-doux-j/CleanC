//go:build windows

package cleaner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"cleanc/internal/config"
	"cleanc/internal/logger"

	"golang.org/x/sys/windows"
)

func TestWin32StructLayouts64Bit(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("64-bit struct layout assertion applies to amd64")
	}
	if got := unsafe.Sizeof(shQueryRBInfo{}); got != 24 {
		t.Fatalf("expected sizeof(shQueryRBInfo) == 24 on amd64, got %d", got)
	}
	if got := unsafe.Sizeof(shFileOpStructW{}); got != 56 {
		t.Fatalf("expected sizeof(shFileOpStructW) == 56 on amd64, got %d", got)
	}
}

func TestGetDriveUsageAndQueryRecycleBinReal(t *testing.T) {
	usage, err := GetDriveUsage(`C:\`)
	if err != nil {
		t.Fatalf("GetDriveUsage(C:\\) failed: %v", err)
	}
	if usage.TotalBytes == 0 {
		t.Fatalf("expected C:\\ TotalBytes > 0")
	}
	if usage.UsedBytes+usage.FreeBytes != usage.TotalBytes {
		t.Errorf("UsedBytes(%d) + FreeBytes(%d) != TotalBytes(%d)", usage.UsedBytes, usage.FreeBytes, usage.TotalBytes)
	}
	if usage.UsedPercent <= 0 || usage.UsedPercent > 100 {
		t.Errorf("unexpected UsedPercent: %v", usage.UsedPercent)
	}

	rb, rbErr := QueryRecycleBin(`C:\`)
	if rbErr != nil {
		t.Logf("QueryRecycleBin(C:\\) returned non-fatal status: %v", rbErr)
	} else if rb.SizeBytes < 0 || rb.ItemCount < 0 {
		t.Errorf("unexpected negative recycle bin stats: %+v", rb)
	}
}

func TestConcurrentScanDeduplicationFilterAndJunctionSkip(t *testing.T) {
	sandbox := t.TempDir()
	tempRoot := filepath.Join(sandbox, "MockTemp")
	subDir := filepath.Join(tempRoot, "sub1")
	logsRoot := filepath.Join(sandbox, "MockLogs")
	vaultDir := filepath.Join(sandbox, "SecretVault")

	for _, d := range []string{subDir, logsRoot, vaultDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	mustWriteBytes(t, filepath.Join(subDir, "a.tmp"), 1024)
	mustWriteBytes(t, filepath.Join(subDir, "b.dat"), 2048)
	mustWriteBytes(t, filepath.Join(logsRoot, "cbs.log"), 512)
	mustWriteBytes(t, filepath.Join(logsRoot, "keep_binary.exe"), 4096) // 不匹配 AllowedExts，必须跳过
	mustWriteBytes(t, filepath.Join(vaultDir, "secret.docx"), 8192)     // 位于 Junction 目标内，严禁穿透扫描

	// 在 MockTemp 下建立指向 SecretVault 的 NTFS Junction
	junctionPath := filepath.Join(tempRoot, "evil_junction")
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionPath, vaultDir)
	if out, err := cmd.CombinedOutput(); err == nil {
		defer os.Remove(junctionPath)
	} else {
		t.Logf("mklink /J skipped: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	eng := NewEngine(
		WithRecyclingProvider(RecyclingProvider{
			Query: func(string) (RecycleBinStats, error) {
				return RecycleBinStats{SizeBytes: 4000, ItemCount: 2}, nil
			},
		}),
		WithCategorySpecsBuilder(func() []CategorySpec {
			return []CategorySpec{
				{
					ID:             CatUserTemp,
					Name:           "测试临时目录",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:        "user_temp:1",
							Name:      "主临时目录",
							Kind:      TargetKindDirectory,
							Roots:     []string{tempRoot},
							Recursive: true,
						},
						{
							ID:        "user_temp:dup",
							Name:      "重叠子目录（验证全局去重）",
							Kind:      TargetKindDirectory,
							Roots:     []string{subDir},
							Recursive: true,
						},
					},
				},
				{
					ID:             CatSystemLogs,
					Name:           "测试日志目录",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:          "logs:1",
							Name:        "仅匹配 .log",
							Kind:        TargetKindDirectory,
							Roots:       []string{logsRoot},
							Recursive:   true,
							AllowedExts: []string{".log"},
						},
					},
				},
				{
					ID:             CatRecycleBin,
					Name:           "测试回收站",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:    "rb:c",
							Name:  "C盘回收站",
							Kind:  TargetKindRecycleBin,
							Drive: `C:\`,
						},
					},
				},
			}
		}),
	)

	var progressEvents int
	report, err := eng.ScanSafe(context.Background(), func(evt ProgressEvent) {
		if evt.Phase == "scan" {
			progressEvents++
		}
	})
	if err != nil {
		t.Fatalf("ScanSafe error: %v", err)
	}

	// 预期总大小：1024 (a.tmp) + 2048 (b.dat) + 512 (cbs.log) + 4000 (模拟回收站) = 7584 字节
	const wantBytes = 1024 + 2048 + 512 + 4000
	if report.TotalSizeBytes != wantBytes {
		t.Fatalf("expected TotalSizeBytes == %d (with dedup, ext filter, and junction skip), got %d", wantBytes, report.TotalSizeBytes)
	}
	if progressEvents == 0 {
		t.Errorf("expected scan progress callbacks to be emitted")
	}

	// 验证 SecretVault 内文件毫发无损
	if _, err := os.Stat(filepath.Join(vaultDir, "secret.docx")); err != nil {
		t.Fatalf("SecretVault file missing: %v", err)
	}
}

func TestPermanentCleanSkipsLockedFileAndLogsAudit(t *testing.T) {
	sandbox := t.TempDir()
	tempRoot := filepath.Join(sandbox, "TempContainer")
	nestedDir := filepath.Join(tempRoot, "empty_after_clean")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}

	unlocked1 := filepath.Join(tempRoot, "u1.tmp")
	unlocked2 := filepath.Join(nestedDir, "u2.tmp")
	lockedFile := filepath.Join(tempRoot, "locked_in_use.tmp")

	mustWriteBytes(t, unlocked1, 1000)
	mustWriteBytes(t, unlocked2, 2000)
	mustWriteBytes(t, lockedFile, 5000)

	// 使用 Win32 CreateFile 独占锁定 lockedFile（ShareMode = 0），真实复现 ERROR_SHARING_VIOLATION
	lockedPtr, err := windows.UTF16PtrFromString(lockedFile)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	lockHandle, err := windows.CreateFile(
		lockedPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, // 零共享标志：任何外部删除均返回 ERROR_SHARING_VIOLATION
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile exclusive lock failed: %v", err)
	}
	defer windows.CloseHandle(lockHandle)

	eng := NewEngine(WithCategorySpecsBuilder(func() []CategorySpec {
		return []CategorySpec{
			{
				ID:             CatUserTemp,
				Name:           "用户临时文件",
				Tier:           TierSafe,
				DefaultChecked: true,
				SubTargets: []SubTargetSpec{
					{
						ID:                 "user_temp:test",
						Name:               "测试临时目录",
						Kind:               TargetKindDirectory,
						Roots:              []string{tempRoot},
						Recursive:          true,
						RemoveEmptySubdirs: true,
					},
				},
			},
		}
	}))

	logMgr, err := logger.NewManager(sandbox)
	if err != nil {
		t.Fatalf("logger.NewManager: %v", err)
	}
	sess, err := logMgr.StartSession(logger.SessionOptions{
		Enabled:    true,
		Trigger:    "unit_test",
		DeleteMode: string(config.DeleteModePermanent),
		Level:      "safe",
		IsAdmin:    false,
	})
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}

	res, err := eng.ExecuteClean(context.Background(), CleanRequest{
		SelectedIDs: []string{CatUserTemp},
		DeleteMode:  config.DeleteModePermanent,
	}, sess, nil)
	if err != nil {
		t.Fatalf("ExecuteClean returned error instead of skipping locked file: %v", err)
	}

	if res.Summary.DeletedCount != 2 || res.Summary.SkippedCount != 1 || res.Summary.FreedBytes != 3000 {
		t.Fatalf("unexpected clean summary: %+v", res.Summary)
	}

	// 验证未锁定文件与变空的子文件夹已被清理，而容器根与被锁定的文件完好无损
	if _, err := os.Stat(unlocked1); !os.IsNotExist(err) {
		t.Errorf("expected unlocked1 to be deleted")
	}
	if _, err := os.Stat(nestedDir); !os.IsNotExist(err) {
		t.Errorf("expected empty nestedDir to be removed")
	}
	if _, err := os.Stat(tempRoot); err != nil {
		t.Errorf("expected container root %q to remain intact", tempRoot)
	}
	if _, err := os.Stat(lockedFile); err != nil {
		t.Errorf("expected exclusively locked file %q to remain untouched", lockedFile)
	}

	// 校验结构化审计日志同时记录了 DELETED 与 sharing violation SKIPPED
	logBytes, err := os.ReadFile(res.Summary.LogFilePath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	logText := string(logBytes)
	if !strings.Contains(logText, "sharing violation") || !strings.Contains(logText, "| DELETED |") {
		t.Errorf("expected audit log to contain DELETED and sharing violation skip, got:\n%s", logText)
	}
}

func TestRecycleBinOrderingAndBatchFallback(t *testing.T) {
	sandbox := t.TempDir()
	tempRoot := filepath.Join(sandbox, "RecycleModeTemp")
	if err := os.MkdirAll(tempRoot, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	f1 := filepath.Join(tempRoot, "ok1.tmp")
	f2 := filepath.Join(tempRoot, "locked.tmp")
	f3 := filepath.Join(tempRoot, "ok2.tmp")
	mustWriteBytes(t, f1, 500)
	mustWriteBytes(t, f2, 900)
	mustWriteBytes(t, f3, 600)

	var callOrder []string
	eng := NewEngine(
		WithRecyclingProvider(RecyclingProvider{
			Query: func(string) (RecycleBinStats, error) {
				return RecycleBinStats{SizeBytes: 2000, ItemCount: 1}, nil
			},
			Empty: func(string) error {
				callOrder = append(callOrder, "EMPTY_OLD_RB")
				return nil
			},
			RecycleBat: func(paths []string) error {
				callOrder = append(callOrder, "BATCH_TRY")
				// 模拟批内存在锁定文件导致整批失败，触发引擎自动单文件回退
				return errSharingViolation
			},
			RecycleOne: func(p string) error {
				callOrder = append(callOrder, "ONE:"+filepath.Base(p))
				if strings.HasSuffix(strings.ToLower(p), "locked.tmp") {
					return errSharingViolation
				}
				return os.Remove(p)
			},
		}),
		WithCategorySpecsBuilder(func() []CategorySpec {
			// 故意把 CatUserTemp 排在 CatRecycleBin 前面，验证引擎依然会强制先执行 EMPTY_OLD_RB！
			return []CategorySpec{
				{
					ID:             CatUserTemp,
					Name:           "用户临时文件",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:        "ut:1",
							Name:      "临时目录",
							Kind:      TargetKindDirectory,
							Roots:     []string{tempRoot},
							Recursive: true,
						},
					},
				},
				{
					ID:             CatRecycleBin,
					Name:           "回收站",
					Tier:           TierSafe,
					DefaultChecked: true,
					SubTargets: []SubTargetSpec{
						{
							ID:    "rb:1",
							Name:  "C盘回收站",
							Kind:  TargetKindRecycleBin,
							Drive: `C:\`,
						},
					},
				},
			}
		}),
	)

	res, err := eng.ExecuteClean(context.Background(), CleanRequest{
		OnlyDefaultSafe: true,
		DeleteMode:      config.DeleteModeRecycleBin,
	}, nil, nil)
	if err != nil {
		t.Fatalf("ExecuteClean(recycle_bin) error: %v", err)
	}

	if len(callOrder) < 2 || callOrder[0] != "EMPTY_OLD_RB" || callOrder[1] != "BATCH_TRY" {
		t.Fatalf("expected EMPTY_OLD_RB before BATCH_TRY + per-file fallback, got callOrder=%v", callOrder)
	}

	// 预期释放：2000 (清空旧回收站) + 500 (ok1) + 600 (ok2) = 3100 字节；跳过 locked.tmp 1 个
	if res.Summary.FreedBytes != 3100 {
		t.Errorf("expected FreedBytes == 3100, got %d", res.Summary.FreedBytes)
	}
	var totalSkipped int
	for _, st := range res.CategoryStats {
		totalSkipped += st.SkippedCount
	}
	if totalSkipped != 1 {
		t.Errorf("expected totalSkipped == 1 for locked.tmp, got %d (stats=%+v)", totalSkipped, res.CategoryStats)
	}
	if !errors.Is(func() error { _, err := os.Stat(f1); return err }(), os.ErrNotExist) {
		t.Errorf("expected ok1.tmp to be recycled")
	}
	if _, err := os.Stat(f2); err != nil {
		t.Errorf("expected locked.tmp to remain untouched")
	}
}

func mustWriteBytes(t *testing.T, p string, size int) {
	t.Helper()
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = 'x'
	}
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", p, err)
	}
}
