//go:build windows

package analyzer

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
)

func TestConcurrentAnalyzeTreeRollupTopNAndDrillDown(t *testing.T) {
	sandbox := t.TempDir()
	scanRoot := filepath.Join(sandbox, "MockC")
	dirGames := filepath.Join(scanRoot, "Games", "RPG")
	dirDownloads := filepath.Join(scanRoot, "Downloads")
	dirTiny := filepath.Join(scanRoot, "Logs")
	externalSecret := filepath.Join(sandbox, "ExternalVault")

	for _, d := range []string{dirGames, dirDownloads, dirTiny, externalSecret} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", d, err)
		}
	}

	// 写入不同体积量级的文件以验证目录汇总与 Top N 排序
	mustCreateSizedFile(t, filepath.Join(dirGames, "map_pack.pak"), 1_200_000)      // 1.2 MB (#1)
	mustCreateSizedFile(t, filepath.Join(dirDownloads, "installer.iso"), 900_000)  // 900 KB (#2)
	mustCreateSizedFile(t, filepath.Join(dirDownloads, "archive.zip"), 400_000)    // 400 KB (#3)
	mustCreateSizedFile(t, filepath.Join(dirTiny, "trace.log"), 50_000)            // 50 KB  (#4)
	mustCreateSizedFile(t, filepath.Join(externalSecret, "vault.bin"), 10_000_000) // 10 MB，通过 Junction 挂载，严禁统计！

	// 在 scanRoot 下创建指向 ExternalVault 的 NTFS Junction，验证 FindFirstFileExW 重解析点跳过
	junctionDir := filepath.Join(scanRoot, "junction_to_external")
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionDir, externalSecret)
	if out, err := cmd.CombinedOutput(); err == nil {
		defer os.Remove(junctionDir)
	} else {
		t.Logf("mklink /J skipped: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	eng := NewEngine()
	report, err := eng.Analyze(context.Background(), scanRoot, nil)
	if err != nil {
		t.Fatalf("Analyze error: %v", err)
	}

	const wantTotal = 1_200_000 + 900_000 + 400_000 + 50_000
	if report.TotalScanBytes != wantTotal {
		t.Fatalf("expected TotalScanBytes == %d (excluding junction), got %d", wantTotal, report.TotalScanBytes)
	}
	if report.TotalFiles != 4 {
		t.Errorf("expected TotalFiles == 4, got %d", report.TotalFiles)
	}

	// 验证一级子目录按总体积降序排列：Downloads (1.3MB) > Games (1.2MB) > Logs (50KB)
	if len(report.RootTree.Children) != 3 {
		t.Fatalf("expected 3 top-level children, got %d", len(report.RootTree.Children))
	}
	if report.RootTree.Children[0].Name != "Downloads" || report.RootTree.Children[0].SizeBytes != 1_300_000 {
		t.Errorf("expected #1 child Downloads (1300000), got %+v", report.RootTree.Children[0])
	}
	if report.RootTree.Children[1].Name != "Games" || report.RootTree.Children[1].SizeBytes != 1_200_000 {
		t.Errorf("expected #2 child Games (1200000), got %+v", report.RootTree.Children[1])
	}

	// 验证目录秒级下钻查询 GetDirectoryChildren
	gamesView, err := eng.GetDirectoryChildren(filepath.Join(scanRoot, "Games"))
	if err != nil {
		t.Fatalf("GetDirectoryChildren(Games) error: %v", err)
	}
	if len(gamesView.Children) != 1 || gamesView.Children[0].Name != "RPG" || gamesView.Children[0].PercentOfParent != 100 {
		t.Errorf("unexpected drill-down children for Games: %+v", gamesView.Children)
	}

	// 验证 Top N 阈值过滤
	over500KB, err := eng.FilterTopFiles(500_000, 100)
	if err != nil {
		t.Fatalf("FilterTopFiles error: %v", err)
	}
	if len(over500KB) != 2 || over500KB[0].Name != "map_pack.pak" || over500KB[1].Name != "installer.iso" {
		t.Fatalf("unexpected FilterTopFiles(>500KB): %+v", over500KB)
	}
}

func TestExplorerRevealAndSafeDeleteGuards(t *testing.T) {
	sandbox := t.TempDir()
	folderWithSpace := filepath.Join(sandbox, "Folder With Spaces 中文")
	if err := os.MkdirAll(folderWithSpace, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	bigFile := filepath.Join(folderWithSpace, "huge_video.mp4")
	recycledFile := filepath.Join(folderWithSpace, "old_backup.zip")
	mustCreateSizedFile(t, bigFile, 600_000)
	mustCreateSizedFile(t, recycledFile, 300_000)

	var launchedCmd string
	var recycledTarget string
	eng := NewEngine(
		WithExplorerLauncher(func(cmdLine string) error {
			launchedCmd = cmdLine
			return nil
		}),
		WithRecycleFunc(func(absPath string) error {
			recycledTarget = absPath
			return os.Remove(absPath)
		}),
	)

	if _, err := eng.Analyze(context.Background(), sandbox, nil); err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	// 1. 验证在资源管理器中定位带空格与中文路径时的命令格式
	if err := eng.RevealInExplorer(bigFile); err != nil {
		t.Fatalf("RevealInExplorer error: %v", err)
	}
	if !strings.Contains(launchedCmd, `/select,"`) || !strings.Contains(launchedCmd, "huge_video.mp4") {
		t.Errorf("unexpected explorer select cmdLine: %s", launchedCmd)
	}

	// 2. 未确认时必须拒绝删除
	if _, err := eng.DeleteItem(context.Background(), DeleteItemRequest{
		TargetPath: bigFile,
		DeleteMode: config.DeleteModePermanent,
		Confirmed:  false,
	}, nil); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("expected ErrConfirmationRequired when Confirmed==false, got %v", err)
	}

	// 3. 受白名单保护的核心系统路径必须强制拦截
	if _, err := eng.DeleteItem(context.Background(), DeleteItemRequest{
		TargetPath: `C:\Windows\System32\cmd.exe`,
		DeleteMode: config.DeleteModePermanent,
		Confirmed:  true,
	}, nil); !errors.Is(err, safety.ErrSystemProtected) {
		t.Fatalf("SECURITY FAILURE: expected ErrSystemProtected for System32\\cmd.exe, got %v", err)
	}

	// 4. 确认后彻底删除合法大文件，验证审计日志写入且快照排行榜与父目录体积同步扣减
	logMgr, _ := logger.NewManager(sandbox)
	sess, _ := logMgr.StartSession(logger.SessionOptions{
		Enabled:    true,
		Trigger:    "analyzer_single",
		DeleteMode: "permanent",
		Level:      "single_item",
	})
	delRes, err := eng.DeleteItem(context.Background(), DeleteItemRequest{
		TargetPath: bigFile,
		DeleteMode: config.DeleteModePermanent,
		Confirmed:  true,
	}, sess)
	if err != nil {
		t.Fatalf("DeleteItem(permanent) error: %v", err)
	}
	if delRes.FreedBytes != 600_000 || delRes.Summary.LogFilePath == "" {
		t.Errorf("unexpected DeleteItem result: %+v", delRes)
	}

	// 5. 确认后将另一文件移入回收站
	recRes, err := eng.DeleteItem(context.Background(), DeleteItemRequest{
		TargetPath: recycledFile,
		DeleteMode: config.DeleteModeRecycleBin,
		Confirmed:  true,
	}, nil)
	if err != nil {
		t.Fatalf("DeleteItem(recycle_bin) error: %v", err)
	}
	if recRes.FreedBytes != 300_000 || !strings.EqualFold(recycledTarget, recycledFile) {
		t.Errorf("unexpected RecycleBin delete result: %+v, target=%q", recRes, recycledTarget)
	}

	// 验证缓存 Top 列表已自动清空这两个已删除的大文件
	remaining, _ := eng.FilterTopFiles(0, 100)
	for _, f := range remaining {
		if strings.EqualFold(f.Path, bigFile) || strings.EqualFold(f.Path, recycledFile) {
			t.Errorf("deleted file %q still present in cached TopFiles", f.Path)
		}
	}
}

func mustCreateSizedFile(t *testing.T, p string, size int) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %q: %v", p, err)
	}
	if size > 0 {
		if err := f.Truncate(int64(size)); err != nil {
			_ = f.Close()
			t.Fatalf("truncate %q: %v", p, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %q: %v", p, err)
	}
}
