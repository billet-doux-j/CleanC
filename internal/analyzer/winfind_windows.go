//go:build windows

package analyzer

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procFindFirstFileExW = modKernel32.NewProc("FindFirstFileExW")
)

const (
	// Win32 FindFirstFileExW 参数常量（minwinbase.h）
	findExInfoBasic           = 1          // 不查询 8.3 短文件名，显著提升 NTFS 遍历吞吐
	findExSearchNameMatch     = 0          // 标准通配匹配
	findFirstExLargeFetch     = 0x00000002 // 使用大内核目录缓冲区，减少内核切换次数
	fileAttrRecallOnDataAccess = 0x00400000 // OneDrive / 云盘未下载到本地的纯云端占位文件属性
	fileAttrVirtual           = 0x00010000
)

type rawFileItem struct {
	name      string
	sizeBytes int64
	modTime   int64 // Unix 秒级时间戳，仅在进入最小堆时格式化字符串，避免百万次字符串分配
}

// readDirFast 使用 Win32 FindFirstFileExW 一次性读取指定目录下的直属常规文件与非重解析点子目录名。
// 遇到无权限目录（ERROR_ACCESS_DENIED）直接返回空结果与 err，由上层静默跳过。
func readDirFast(absDir string) (files []rawFileItem, subDirs []string, err error) {
	pattern := toExtendedSearchPattern(absDir)
	patternPtr, pErr := windows.UTF16PtrFromString(pattern)
	if pErr != nil {
		return nil, nil, pErr
	}

	var data windows.Win32finddata
	r1, _, e1 := procFindFirstFileExW.Call(
		uintptr(unsafe.Pointer(patternPtr)),
		uintptr(findExInfoBasic),
		uintptr(unsafe.Pointer(&data)),
		uintptr(findExSearchNameMatch),
		0,
		uintptr(findFirstExLargeFetch),
	)
	handle := windows.Handle(r1)
	if handle == windows.InvalidHandle {
		if errors.Is(e1, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(e1, syscall.ERROR_NO_MORE_FILES) {
			return nil, nil, nil
		}
		return nil, nil, e1
	}
	defer windows.FindClose(handle)

	for {
		name := windows.UTF16ToString(data.FileName[:])
		if name != "" && name != "." && name != ".." {
			attrs := data.FileAttributes
			// 1. 严格跳过所有重解析点（Symlink / NTFS Junction / Volume Mount Point），防止循环递归与跨盘误算
			if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
				if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
					subDirs = append(subDirs, name)
				} else if attrs&(fileAttrRecallOnDataAccess|fileAttrVirtual) == 0 {
					// 2. 排除未下载到本地磁盘的云端占位文件，仅统计真实占用本地磁盘扇区的常规文件
					sz := (int64(data.FileSizeHigh) << 32) | int64(data.FileSizeLow)
					if sz < 0 {
						sz = 0
					}
					files = append(files, rawFileItem{
						name:      name,
						sizeBytes: sz,
						modTime:   filetimeToUnixSeconds(data.LastWriteTime.HighDateTime, data.LastWriteTime.LowDateTime),
					})
				}
			}
		}

		if nextErr := windows.FindNextFile(handle, &data); nextErr != nil {
			break
		}
	}

	return files, subDirs, nil
}

func toExtendedSearchPattern(absDir string) string {
	clean := strings.TrimRight(absDir, `\`)
	if strings.HasPrefix(clean, `\\?\`) {
		return clean + `\*`
	}
	return `\\?\` + clean + `\*`
}

// filetimeToUnixSeconds 直接按 100ns 滴答无符号整数转换为 Unix 秒级时间戳，
// 避免特殊系统文件（1601-01-01 零时间戳）或远期时间戳触发 syscall.Filetime.Nanoseconds() int64 溢出。
func filetimeToUnixSeconds(high, low uint32) int64 {
	const (
		ticksPerSecond   uint64 = 10_000_000
		windowsEpochDiff uint64 = 11_644_473_600
	)
	ticks := (uint64(high) << 32) | uint64(low)
	secs := ticks / ticksPerSecond
	if secs <= windowsEpochDiff {
		return 0
	}
	return int64(secs - windowsEpochDiff)
}
