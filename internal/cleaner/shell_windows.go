//go:build windows

package cleaner

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modShell32              = windows.NewLazySystemDLL("shell32.dll")
	procSHQueryRecycleBinW  = modShell32.NewProc("SHQueryRecycleBinW")
	procSHEmptyRecycleBinW  = modShell32.NewProc("SHEmptyRecycleBinW")
	procSHFileOperationW    = modShell32.NewProc("SHFileOperationW")
)

const (
	// SHEmptyRecycleBinW 标志位（shellapi.h）
	sherbNoConfirmation = 0x00000001
	sherbNoProgressUI   = 0x00000002
	sherbNoSound        = 0x00000004

	// SHFileOperationW 操作与标志位（shellapi.h）
	foDelete          = 0x0003
	fofSilent         = 0x0004
	fofNoConfirmation = 0x0010
	fofAllowUndo      = 0x0040
	fofNoErrorUI      = 0x0400

	// Windows 内核文件锁定错误码（winerror.h: ERROR_SHARING_VIOLATION = 32, ERROR_LOCK_VIOLATION = 33）
	errSharingViolation = syscall.Errno(32)
	errLockViolation    = syscall.Errno(33)

	// Windows Shell SHFileOperationW 典型错误码
	deSameFile        = 0x71
	deAccessDeniedSrc = 0x78
	dePathTooDeep     = 0x79
	deInvalidFiles    = 0x7C
	winMaxPathLimit   = 259
)

// shQueryRBInfo 对应 64 位 Windows (_WIN64) 下的 SHQUERYRBINFO（自然 8 字节对齐，总大小 24 字节）。
type shQueryRBInfo struct {
	cbSize      uint32
	i64Size     int64
	i64NumItems int64
}

// shFileOpStructW 对应 64 位 Windows (_WIN64) 下的 SHFILEOPSTRUCTW（总大小 56 字节）。
type shFileOpStructW struct {
	hwnd                  uintptr
	wFunc                 uint32
	pFrom                 *uint16
	pTo                   *uint16
	fFlags                uint16
	fAnyOperationsAborted int32
	hNameMappings         uintptr
	lpszProgressTitle     *uint16
}

// RecycleBinStats 表示指定驱动器上 Windows 回收站的占用字节数与项目数量。
type RecycleBinStats struct {
	SizeBytes int64 `json:"sizeBytes"`
	ItemCount int64 `json:"itemCount"`
}

// QueryRecycleBin 调用 SHQueryRecycleBinW 查询指定驱动器（默认 `C:\`）回收站的体积与文件数。
func QueryRecycleBin(drive string) (RecycleBinStats, error) {
	root := normalizeDriveRoot(drive)
	rootPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return RecycleBinStats{}, err
	}

	info := shQueryRBInfo{
		cbSize: uint32(unsafe.Sizeof(shQueryRBInfo{})),
	}
	hr, _, _ := procSHQueryRecycleBinW.Call(
		uintptr(unsafe.Pointer(rootPtr)),
		uintptr(unsafe.Pointer(&info)),
	)
	if hr != 0 {
		// 某些无回收站或尚未初始化 $Recycle.Bin 的卷可能返回 E_FAIL，视为 0 字节
		return RecycleBinStats{}, fmt.Errorf("SHQueryRecycleBinW(%q) failed with HRESULT 0x%X", root, uint32(hr))
	}
	if info.i64Size < 0 {
		info.i64Size = 0
	}
	if info.i64NumItems < 0 {
		info.i64NumItems = 0
	}
	return RecycleBinStats{
		SizeBytes: info.i64Size,
		ItemCount: info.i64NumItems,
	}, nil
}

// EmptyRecycleBin 调用 SHEmptyRecycleBinW 静默清空指定驱动器（默认 `C:\`，不影响其他分区）的回收站。
func EmptyRecycleBin(drive string) error {
	stats, qErr := QueryRecycleBin(drive)
	if qErr == nil && stats.ItemCount == 0 && stats.SizeBytes == 0 {
		return nil
	}

	root := normalizeDriveRoot(drive)
	rootPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}

	flags := uintptr(sherbNoConfirmation | sherbNoProgressUI | sherbNoSound)
	hr, _, _ := procSHEmptyRecycleBinW.Call(
		0,
		uintptr(unsafe.Pointer(rootPtr)),
		flags,
	)
	// E_UNEXPECTED (0x8000FFFF) 在回收站已为空时由 Windows Shell 返回，按幂等成功处理
	if hr != 0 && uint32(hr) != 0x8000FFFF {
		return fmt.Errorf("SHEmptyRecycleBinW(%q) failed with HRESULT 0x%X", root, uint32(hr))
	}
	return nil
}

// MoveFileToRecycleBin 调用 SHFileOperationW (FO_DELETE + FOF_ALLOWUNDO) 将单个文件或目录静默移入回收站。
func MoveFileToRecycleBin(absPath string) error {
	cleanPath := strings.TrimPrefix(absPath, `\\?\`)
	if len(cleanPath) >= winMaxPathLimit {
		return fmt.Errorf("path length (%d) exceeds Windows Recycle Bin MAX_PATH (%d)", len(cleanPath), winMaxPathLimit)
	}
	buf, err := encodeDoubleNullUTF16([]string{cleanPath})
	if err != nil {
		return err
	}
	return runSHFileDeleteUndo(buf)
}

// MoveBatchToRecycleBin 将一批（如 64 个）已通过白名单校验的文件一次性移入回收站以大幅提升吞吐性能。
// 若整批成功则返回 nil；若返回非 nil 错误，调用方应回退对批内文件逐个调用 MoveFileToRecycleBin 以精确定位被占用的单文件。
func MoveBatchToRecycleBin(absPaths []string) error {
	if len(absPaths) == 0 {
		return nil
	}
	cleaned := make([]string, 0, len(absPaths))
	for _, p := range absPaths {
		cp := strings.TrimPrefix(p, `\\?\`)
		if len(cp) >= winMaxPathLimit {
			return fmt.Errorf("batch contains path exceeding MAX_PATH")
		}
		cleaned = append(cleaned, cp)
	}
	buf, err := encodeDoubleNullUTF16(cleaned)
	if err != nil {
		return err
	}
	return runSHFileDeleteUndo(buf)
}

func runSHFileDeleteUndo(doubleNullUTF16 []uint16) error {
	op := shFileOpStructW{
		hwnd:   0,
		wFunc:  foDelete,
		pFrom:  &doubleNullUTF16[0],
		fFlags: fofAllowUndo | fofNoConfirmation | fofNoErrorUI | fofSilent,
	}
	ret, _, _ := procSHFileOperationW.Call(uintptr(unsafe.Pointer(&op)))
	if ret != 0 {
		return classifyShellDeleteCode(uint32(ret))
	}
	if op.fAnyOperationsAborted != 0 {
		return errors.New("shell recycle operation partially aborted")
	}
	return nil
}

// encodeDoubleNullUTF16 构造 SHFileOperationW 要求的 PCZZWSTR（每项以单个 NUL 分隔、末尾以双 NUL 结尾）。
func encodeDoubleNullUTF16(paths []string) ([]uint16, error) {
	var total []uint16
	for _, p := range paths {
		if strings.IndexByte(p, 0) >= 0 {
			return nil, errors.New("path contains embedded NUL")
		}
		u16, err := syscall.UTF16FromString(p) // 包含末尾 1 个 NUL
		if err != nil {
			return nil, err
		}
		total = append(total, u16...)
	}
	// 追加第二个结尾 NUL，形成双零终止符 \0\0
	total = append(total, 0)
	return total, nil
}

func classifyShellDeleteCode(code uint32) error {
	switch code {
	case uint32(errSharingViolation):
		return fmt.Errorf("sharing violation (locked by running process): code 0x%X", code)
	case uint32(errLockViolation):
		return fmt.Errorf("file lock violation: code 0x%X", code)
	case uint32(syscall.ERROR_ACCESS_DENIED), deAccessDeniedSrc:
		return fmt.Errorf("access denied (locked or insufficient privilege): code 0x%X", code)
	case uint32(syscall.ERROR_FILE_NOT_FOUND), uint32(syscall.ERROR_PATH_NOT_FOUND):
		return os.ErrNotExist
	case dePathTooDeep, deInvalidFiles, deSameFile:
		return fmt.Errorf("shell recycle rejected path: code 0x%X", code)
	default:
		return fmt.Errorf("SHFileOperationW failed with code 0x%X", code)
	}
}

// ClassifyDeleteError 将 os.Remove 或系统调用错误归一化为简洁可读的审计日志跳过原因。
func ClassifyDeleteError(err error) (isGone bool, reason string) {
	if err == nil {
		return false, ""
	}
	if errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return true, ""
	}
	if errors.Is(err, errSharingViolation) {
		return false, "sharing violation (locked by running process)"
	}
	if errors.Is(err, errLockViolation) {
		return false, "file lock violation (locked by process)"
	}
	if errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, os.ErrPermission) {
		return false, "access denied (locked or insufficient privilege)"
	}
	return false, err.Error()
}

func normalizeDriveRoot(drive string) string {
	d := strings.TrimSpace(drive)
	if d == "" {
		return `C:\`
	}
	if len(d) >= 2 && d[1] == ':' {
		return strings.ToUpper(d[:1]) + `:\`
	}
	return `C:\`
}
