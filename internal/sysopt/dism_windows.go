//go:build windows

package sysopt

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cleanc/internal/cleaner"
	"cleanc/internal/logger"
)

const (
	defaultDISMAnalyzeTimeout = 3 * time.Minute
	defaultDISMCleanupTimeout = 12 * time.Minute
)

// DISMAnalysisResult 描述按需执行 Dism.exe /AnalyzeComponentStore 返回的组件存储评估信息。
type DISMAnalysisResult struct {
	CleanupRecommended bool   `json:"cleanupRecommended"`
	RawOutput          string `json:"rawOutput"`
	DurationMs         int64  `json:"durationMs"`
}

// AnalyzeWinSxS 按需调用 `System32\Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore` 分析组件库冗余情况。
// 注意：由于 DISM 深度分析本身耗时 30~90 秒，常规“一键快速扫描”不会阻塞调用此函数，仅在用户主动请求深度诊断时触发。
func (m *Manager) AnalyzeWinSxS(ctx context.Context) (DISMAnalysisResult, error) {
	if !m.adminCheck() {
		return DISMAnalysisResult{}, ErrAdminRequired
	}

	timeout := m.dismAnalyzeTimeout
	if timeout <= 0 {
		timeout = defaultDISMAnalyzeTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	started := time.Now()
	dismExe := resolveSystem32Binary("Dism.exe")
	out, _, err := m.runner.Run(runCtx, dismExe, "/Online", "/Cleanup-Image", "/AnalyzeComponentStore")
	if err != nil {
		return DISMAnalysisResult{}, formatCommandFailure("Dism /AnalyzeComponentStore", err, out)
	}

	lower := strings.ToLower(out)
	// 同时兼容英文版 ("Component Store Cleanup Recommended : Yes") 与中文版 ("组件存储清理推荐 : 是")
	recommended := strings.Contains(lower, "recommended : yes") ||
		strings.Contains(out, "清理推荐 : 是") ||
		strings.Contains(out, "建议进行组件存储清理 : 是")

	return DISMAnalysisResult{
		CleanupRecommended: recommended,
		RawOutput:          out,
		DurationMs:         time.Since(started).Milliseconds(),
	}, nil
}

// RunDISMComponentCleanup 调用官方 `System32\Dism.exe /Online /Cleanup-Image /StartComponentCleanup /NoRestart`
// 安全清理 WinSxS 旧版本冗余组件，并通过前后 C 盘可用空间差值估算实际释放体积。
func (m *Manager) RunDISMComponentCleanup(ctx context.Context) (freedBytes int64, output string, err error) {
	if !m.adminCheck() {
		return 0, "", ErrAdminRequired
	}

	beforeDrive, beforeErr := cleaner.GetDriveUsage(`C:\`)

	timeout := m.dismCleanupTimeout
	if timeout <= 0 {
		timeout = defaultDISMCleanupTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dismExe := resolveSystem32Binary("Dism.exe")
	out, _, runErr := m.runner.Run(
		runCtx,
		dismExe,
		"/Online",
		"/Cleanup-Image",
		"/StartComponentCleanup",
		"/NoRestart",
	)
	if runErr != nil {
		return 0, out, formatCommandFailure("Dism /StartComponentCleanup", runErr, out)
	}

	afterDrive, afterErr := cleaner.GetDriveUsage(`C:\`)
	if beforeErr == nil && afterErr == nil && afterDrive.FreeBytes > beforeDrive.FreeBytes {
		delta := afterDrive.FreeBytes - beforeDrive.FreeBytes
		freedBytes = int64(delta)
	}
	return freedBytes, out, nil
}

// estimateWinSxSPendingBytes 在毫秒级快速读取 WinSxS\Temp 与 ManifestCache 的挂起缓存体积作为快速扫描参考值（绝不直接删除，清理仍只走官方 DISM）。
func estimateWinSxSPendingBytes(winRoot string) int64 {
	if strings.TrimSpace(winRoot) == "" {
		winRoot = `C:\Windows`
	}
	var total int64
	for _, sub := range []string{
		filepath.Join(winRoot, `WinSxS\Temp\PendingDeletes`),
		filepath.Join(winRoot, `WinSxS\Temp\TransformerRollbackData`),
		filepath.Join(winRoot, `WinSxS\Backup`),
	} {
		entries, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
				continue
			}
			if fi, sErr := e.Info(); sErr == nil && fi.Size() > 0 {
				total += fi.Size()
			}
		}
	}
	return total
}

func formatDISMSummaryDetail(freed int64) string {
	return "Dism.exe /Online /Cleanup-Image /StartComponentCleanup /NoRestart (reclaimed ~" + logger.FormatBytes(freed) + ")"
}
