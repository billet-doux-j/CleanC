//go:build windows

package cleaner

import (
	"fmt"
	"math"
	"strings"

	"cleanc/internal/logger"

	"golang.org/x/sys/windows"
)

// DriveUsage 描述磁盘分区（默认 C:\）的空间占用情况，供仪表盘进度条直接绑定展示。
type DriveUsage struct {
	Drive       string  `json:"drive"`
	TotalBytes  uint64  `json:"totalBytes"`
	FreeBytes   uint64  `json:"freeBytes"`
	UsedBytes   uint64  `json:"usedBytes"`
	UsedPercent float64 `json:"usedPercent"`
	TotalHuman  string  `json:"totalHuman"`
	UsedHuman   string  `json:"usedHuman"`
	FreeHuman   string  `json:"freeHuman"`
}

// GetDriveUsage 调用 Win32 GetDiskFreeSpaceEx 获取指定盘符（为空时默认 `C:\`）的总容量、可用空间与已用占比。
func GetDriveUsage(drive string) (DriveUsage, error) {
	d := strings.TrimSpace(drive)
	if d == "" {
		d = `C:\`
	} else if len(d) == 2 && d[1] == ':' {
		d += `\`
	}
	d = strings.ToUpper(d[:1]) + d[1:]

	drivePtr, err := windows.UTF16PtrFromString(d)
	if err != nil {
		return DriveUsage{}, fmt.Errorf("cleaner: invalid drive %q: %w", d, err)
	}

	var freeAvailableToCaller uint64
	var totalBytes uint64
	var totalFreeBytes uint64
	if err := windows.GetDiskFreeSpaceEx(drivePtr, &freeAvailableToCaller, &totalBytes, &totalFreeBytes); err != nil {
		return DriveUsage{}, fmt.Errorf("cleaner: GetDiskFreeSpaceEx(%q) failed: %w", d, err)
	}

	var usedBytes uint64
	if totalBytes >= totalFreeBytes {
		usedBytes = totalBytes - totalFreeBytes
	}

	var pct float64
	if totalBytes > 0 {
		pct = math.Round((float64(usedBytes)/float64(totalBytes))*10000) / 100
	}

	return DriveUsage{
		Drive:       d,
		TotalBytes:  totalBytes,
		FreeBytes:   totalFreeBytes,
		UsedBytes:   usedBytes,
		UsedPercent: pct,
		TotalHuman:  logger.FormatBytes(safeUint64ToInt64(totalBytes)),
		UsedHuman:   logger.FormatBytes(safeUint64ToInt64(usedBytes)),
		FreeHuman:   logger.FormatBytes(safeUint64ToInt64(totalFreeBytes)),
	}, nil
}

func safeUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
