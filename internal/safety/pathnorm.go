//go:build windows

package safety

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	// ErrEmptyOrInvalidPath 表示路径为空、含非法控制字符、设备名或 NTFS 备用数据流（ADS）。
	ErrEmptyOrInvalidPath = errors.New("safety: empty or invalid windows path")
	// ErrRelativeOrUNCPath 表示路径不是本地盘符绝对路径（如相对路径、盘符相对路径或 UNC 网络路径）。
	ErrRelativeOrUNCPath = errors.New("safety: relative, device, or UNC network paths are forbidden")
)

// reservedDOSNames 为 Windows 保留设备名（不区分大小写，带或不带扩展名均禁止作为清理目标）。
var reservedDOSNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// NormalizeWindowsPath 对输入的 Windows 路径进行严格语法校验、扩展前缀剥离、尾随空格/句点消除与 8.3 短路径展开。
// 返回格式统一为大写盘符开头的标准绝对路径（如 `C:\Windows\Temp\a.tmp`，盘符根目录为 `C:\`）。
func NormalizeWindowsPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrEmptyOrInvalidPath
	}
	if strings.IndexByte(trimmed, 0) >= 0 {
		return "", fmt.Errorf("%w: contains NUL byte", ErrEmptyOrInvalidPath)
	}

	// 统一斜杠以便识别扩展前缀
	p := strings.ReplaceAll(trimmed, "/", `\`)

	// 拦截设备命名空间 \\.\ 与 UNC 扩展前缀 \\?\UNC\
	upperPrefix := strings.ToUpper(p)
	if strings.HasPrefix(upperPrefix, `\\.\`) {
		return "", fmt.Errorf("%w: win32 device namespace %q", ErrRelativeOrUNCPath, raw)
	}
	if strings.HasPrefix(upperPrefix, `\\?\UNC\`) {
		return "", fmt.Errorf("%w: UNC path %q", ErrRelativeOrUNCPath, raw)
	}

	// 剥离本机长路径前缀 \\?\ 或 NT 前缀 \??\
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\??\`) {
		p = p[4:]
	}

	// 拦截普通 UNC 路径 \\server\share
	if strings.HasPrefix(p, `\\`) {
		return "", fmt.Errorf("%w: UNC path %q", ErrRelativeOrUNCPath, raw)
	}

	// 必须严格满足 `<DriveLetter>:\` 格式（拦截 `C:foo` 盘符相对路径与无盘符相对路径）
	if len(p) < 3 || !isASCIIAlpha(p[0]) || p[1] != ':' || p[2] != '\\' {
		return "", fmt.Errorf("%w: must be drive-rooted absolute path, got %q", ErrRelativeOrUNCPath, raw)
	}

	// 拦截盘符冒号之后的任何额外冒号（防御 NTFS Alternate Data Streams，如 C:\Temp\a.txt:stream）
	if strings.ContainsRune(p[2:], ':') {
		return "", fmt.Errorf("%w: NTFS alternate data stream or invalid colon in %q", ErrEmptyOrInvalidPath, raw)
	}

	// 在 Clean 之前拆分各段，消除 Win32 API 静默忽略的段尾空格与句点（防御 `System32.` / `System32 ` 绕过），
	// 但保留 `.` 与 `..` 交由 filepath.Clean 正确折叠。
	drive := strings.ToUpper(p[:2])
	rawSegments := strings.Split(p[3:], `\`)
	cleanedSegments := make([]string, 0, len(rawSegments))
	for _, seg := range rawSegments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			cleanedSegments = append(cleanedSegments, seg)
			continue
		}
		// Win32 打开文件时会自动剥离路径组件末尾的句点和空格
		canonicalSeg := strings.TrimRight(seg, ". ")
		if canonicalSeg == "" {
			return "", fmt.Errorf("%w: degenerate path segment %q in %q", ErrEmptyOrInvalidPath, seg, raw)
		}
		if containsInvalidWin32Chars(canonicalSeg) {
			return "", fmt.Errorf("%w: illegal character in segment %q", ErrEmptyOrInvalidPath, seg)
		}
		if isReservedDOSSegment(canonicalSeg) {
			return "", fmt.Errorf("%w: reserved DOS device name %q", ErrEmptyOrInvalidPath, seg)
		}
		cleanedSegments = append(cleanedSegments, canonicalSeg)
	}

	joined := drive + `\` + strings.Join(cleanedSegments, `\`)
	cleaned := filepath.Clean(joined)
	if len(cleaned) == 2 && cleaned[1] == ':' {
		cleaned += `\`
	}
	// 确保盘符始终大写
	cleaned = strings.ToUpper(cleaned[:1]) + cleaned[1:]

	// 对磁盘上已存在的前缀部分展开 8.3 短文件名（如 C:\PROGRA~1 -> C:\Program Files）
	cleaned = expandExistingLongPath(cleaned)
	return cleaned, nil
}

const (
	maxReparseResolveHops = 32
	symlinkFlagRelative   = 0x00000001
	errCantResolveName    = syscall.Errno(1921) // ERROR_CANT_RESOLVE_FILENAME（循环联接点典型内核错误码）
)

// ResolveTargetPath 在 NormalizeWindowsPath 基础上解析路径（或其最深已存在祖先目录）的符号链接与 NTFS 目录联接（Junction），
// 采用 Win32 GetFinalPathNameByHandle + FSCTL_GET_REPARSE_POINT 双引擎内核级解析，
// 彻底防止通过 `C:\Temp\link_to_system32\cmd.exe` 或指向无权限受保护目录（如 System Volume Information）的联接点穿透误删。
func ResolveTargetPath(normalized string) string {
	resolved, err := ResolveTargetPathStrict(normalized)
	if err != nil || resolved == "" {
		return normalized
	}
	return resolved
}

// ResolveTargetPathStrict 严格解析路径中的符号链接与 NTFS 目录联接（含目标目录 ACL 拒绝访问或悬空目标的场景）。
// 若检测到自指/互指循环联接（Directory Loop Junction）或无法安全解析的挂载重解析点，显式返回 ErrReparseLoopOrUnresolvable（Fail-Closed）。
func ResolveTargetPathStrict(normalized string) (string, error) {
	cur, err := NormalizeWindowsPath(normalized)
	if err != nil {
		return "", err
	}

	visited := make(map[string]struct{}, 8)
	for hop := 0; hop <= maxReparseResolveHops; hop++ {
		lowerCur := strings.ToLower(strings.TrimRight(cur, `\`))
		if hop > 0 {
			if _, seen := visited[lowerCur]; seen {
				return "", fmt.Errorf("%w: reparse loop detected at %s", ErrReparseLoopOrUnresolvable, cur)
			}
		}
		visited[lowerCur] = struct{}{}

		existing, suffix := splitDeepestExistingPrefix(cur)
		if existing == "" {
			return cur, nil
		}

		// 优先通过 GetFinalPathNameByHandle 一步解析可访问的真实路径
		if resolved, fErr := getFinalWindowsPath(existing); fErr == nil && resolved != "" {
			normResolved, nErr := NormalizeWindowsPath(resolved)
			if nErr != nil {
				return "", fmt.Errorf("%w: %v", ErrReparseLoopOrUnresolvable, nErr)
			}
			next := normResolved
			if suffix != "" {
				next = filepath.Join(normResolved, suffix)
			}
			if strings.EqualFold(next, cur) {
				return next, nil
			}
			cur = next
			continue
		} else if errors.Is(fErr, errCantResolveName) {
			return "", fmt.Errorf("%w: kernel rejected circular link at %s", ErrReparseLoopOrUnresolvable, existing)
		}

		// 当 GetFinalPathNameByHandle 因目标目录无权限（如指向 System Volume Information）、悬空目标或循环联接失败时，
		// 逐段检查 existing 是否包含重解析点；若完全不含重解析点，则说明其本身即为真实物理路径（如直接校验 C:\System Volume Information）。
		rpSeg, relAfterRP, hasRP, rpErr := findFirstReparseSegment(existing)
		if rpErr != nil {
			return "", fmt.Errorf("%w: %v", ErrReparseLoopOrUnresolvable, rpErr)
		}
		if !hasRP {
			return cur, nil
		}

		// 直接打开重解析点本身（OPEN_REPARSE_POINT，无需目标目录任何 ACL 权限）读取底层联接目标！
		rawTarget, rtErr := readReparseLinkTarget(rpSeg)
		if rtErr != nil {
			return "", fmt.Errorf("%w: unreadable reparse target on %s: %v", ErrReparseLoopOrUnresolvable, rpSeg, rtErr)
		}
		normTarget, ntErr := NormalizeWindowsPath(rawTarget)
		if ntErr != nil {
			return "", fmt.Errorf("%w: unsupported reparse target %q on %s: %v", ErrReparseLoopOrUnresolvable, rawTarget, rpSeg, ntErr)
		}

		next := normTarget
		if relAfterRP != "" {
			next = filepath.Join(next, relAfterRP)
		}
		if suffix != "" {
			next = filepath.Join(next, suffix)
		}
		cur = next
	}

	return "", fmt.Errorf("%w: exceeded %d reparse hops for %s", ErrReparseLoopOrUnresolvable, maxReparseResolveHops, normalized)
}

// HasAnyReparsePointInPath 检测从盘符根下第一级目录起到 path 为止的任意已存在路径段是否包含符号链接或 NTFS 联接点。
func HasAnyReparsePointInPath(path string) (bool, error) {
	norm, err := NormalizeWindowsPath(path)
	if err != nil {
		return false, err
	}
	if isDriveRoot(norm) {
		return false, nil
	}
	_, _, hasRP, rpErr := findFirstReparseSegment(norm)
	return hasRP, rpErr
}

// HasReparsePointRelative 检测从已校验容器根 rootDir 到 targetPath 的相对链路（含 rootDir 自身及所有中间子目录）是否存在重解析点。
// 用于拦截扫描后清理前子目录被并发替换为 NTFS Junction 的 TOCTOU 穿透攻击。
func HasReparsePointRelative(rootDir, targetPath string) (bool, error) {
	if strings.TrimSpace(rootDir) == "" {
		return HasAnyReparsePointInPath(targetPath)
	}
	normRoot, err := NormalizeWindowsPath(rootDir)
	if err != nil {
		return false, err
	}
	normTarget, err := NormalizeWindowsPath(targetPath)
	if err != nil {
		return false, err
	}

	if !isDriveRoot(normRoot) {
		isRP, rpErr := isExactSegmentReparsePoint(normRoot)
		if rpErr != nil {
			if errors.Is(rpErr, os.ErrNotExist) {
				return false, os.ErrNotExist
			}
			return false, rpErr
		}
		if isRP {
			return true, nil
		}
	}

	rootLower := strings.ToLower(strings.TrimRight(normRoot, `\`))
	targetLower := strings.ToLower(strings.TrimRight(normTarget, `\`))
	if targetLower == rootLower {
		return false, nil
	}
	prefix := rootLower + `\`
	if isDriveRoot(normRoot) {
		prefix = strings.ToLower(normRoot)
	}
	if !strings.HasPrefix(targetLower, prefix) {
		// 目标已不在 rootDir 字面子树内，回退全路径段检查
		return HasAnyReparsePointInPath(normTarget)
	}

	rel := strings.TrimPrefix(normTarget[len(prefix):], `\`)
	cur := strings.TrimRight(normRoot, `\`)
	if isDriveRoot(normRoot) {
		cur = normRoot[:2]
	}
	for _, seg := range strings.Split(rel, `\`) {
		if seg == "" {
			continue
		}
		cur = cur + `\` + seg
		isRP, rpErr := isExactSegmentReparsePoint(cur)
		if rpErr != nil {
			if errors.Is(rpErr, os.ErrNotExist) {
				return false, os.ErrNotExist
			}
			return false, rpErr
		}
		if isRP {
			return true, nil
		}
	}
	return false, nil
}

// IsWithinResolvedRoot 校验 targetPath 在完全展开所有重解析点后是否仍严格位于 rootDir 对应的同一卷与同一物理容器子树内部，
// 100% 阻断跨盘符联接（如 C:\Temp\junc -> D:\Projects）与同盘越界联接穿透。
func IsWithinResolvedRoot(rootDir, targetPath string) bool {
	if strings.TrimSpace(rootDir) == "" {
		return true
	}
	resRoot, err1 := ResolveTargetPathStrict(rootDir)
	resTarget, err2 := ResolveTargetPathStrict(targetPath)
	if err1 != nil || err2 != nil || resRoot == "" || resTarget == "" {
		return false
	}
	if isDriveRoot(resRoot) {
		return len(resTarget) > 3 && strings.EqualFold(resTarget[:3], resRoot)
	}
	rootPrefix := strings.ToLower(strings.TrimRight(resRoot, `\`)) + `\`
	targetLower := strings.ToLower(strings.TrimRight(resTarget, `\`))
	return strings.HasPrefix(targetLower, rootPrefix)
}

func findFirstReparseSegment(normPath string) (rpSeg string, relAfter string, hasRP bool, err error) {
	if isDriveRoot(normPath) {
		return "", "", false, nil
	}
	parts := strings.Split(normPath[3:], `\`)
	cur := normPath[:2] // 例如 "C:"
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		cur = cur + `\` + seg
		isRP, rpErr := isExactSegmentReparsePoint(cur)
		if rpErr != nil {
			if errors.Is(rpErr, os.ErrNotExist) {
				return "", "", false, nil
			}
			if errors.Is(rpErr, errCantResolveName) {
				return cur, "", true, rpErr
			}
			// 若上级目录本身无权限导致无法读取子项属性（且上级自身已验证非重解析点），则不再向内报错
			if errors.Is(rpErr, syscall.ERROR_ACCESS_DENIED) || os.IsPermission(rpErr) {
				return "", "", false, nil
			}
			return "", "", false, rpErr
		}
		if isRP {
			var rest string
			if i+1 < len(parts) {
				rest = strings.Join(parts[i+1:], `\`)
			}
			return cur, rest, true, nil
		}
	}
	return "", "", false, nil
}

func isExactSegmentReparsePoint(cleanAbsSeg string) (bool, error) {
	utf16Path, err := windows.UTF16PtrFromString(toLongPathSyntax(cleanAbsSeg))
	if err != nil {
		return false, err
	}
	var data windows.Win32FileAttributeData
	if err := windows.GetFileAttributesEx(utf16Path, windows.GetFileExInfoStandard, (*byte)(unsafePointerFileAttr(&data))); err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return false, os.ErrNotExist
		}
		return false, err
	}
	return data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// readReparseLinkTarget 通过 FILE_FLAG_OPEN_REPARSE_POINT + FSCTL_GET_REPARSE_POINT 直接从联接点自身读取目标路径，
// 即使目标目录被 ACL 拒绝访问（如 System Volume Information）、目标尚不存在或存在自指循环也能精确提取目标。
func readReparseLinkTarget(reparsePath string) (string, error) {
	pathPtr, err := windows.UTF16PtrFromString(toLongPathSyntax(reparsePath))
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)

	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var bytesReturned uint32
	err = windows.DeviceIoControl(
		handle,
		windows.FSCTL_GET_REPARSE_POINT,
		nil,
		0,
		&buf[0],
		uint32(len(buf)),
		&bytesReturned,
		nil,
	)
	if err != nil {
		return "", err
	}
	if bytesReturned < 16 {
		return "", errors.New("reparse buffer too short")
	}

	tag := binary.LittleEndian.Uint32(buf[0:4])
	switch tag {
	case windows.IO_REPARSE_TAG_MOUNT_POINT:
		subOff := int(binary.LittleEndian.Uint16(buf[8:10]))
		subLen := int(binary.LittleEndian.Uint16(buf[10:12]))
		printOff := int(binary.LittleEndian.Uint16(buf[12:14]))
		printLen := int(binary.LittleEndian.Uint16(buf[14:16]))
		const headerSize = 16
		target := decodeUTF16Slice(buf, headerSize+subOff, subLen, int(bytesReturned))
		if target == "" {
			target = decodeUTF16Slice(buf, headerSize+printOff, printLen, int(bytesReturned))
		}
		if target == "" {
			return "", errors.New("empty mount point reparse target")
		}
		return target, nil

	case windows.IO_REPARSE_TAG_SYMLINK:
		if bytesReturned < 20 {
			return "", errors.New("symlink reparse buffer too short")
		}
		subOff := int(binary.LittleEndian.Uint16(buf[8:10]))
		subLen := int(binary.LittleEndian.Uint16(buf[10:12]))
		printOff := int(binary.LittleEndian.Uint16(buf[12:14]))
		printLen := int(binary.LittleEndian.Uint16(buf[14:16]))
		flags := binary.LittleEndian.Uint32(buf[16:20])
		const headerSize = 20
		target := decodeUTF16Slice(buf, headerSize+subOff, subLen, int(bytesReturned))
		if target == "" {
			target = decodeUTF16Slice(buf, headerSize+printOff, printLen, int(bytesReturned))
		}
		if target == "" {
			return "", errors.New("empty symlink reparse target")
		}
		if flags&symlinkFlagRelative != 0 {
			return filepath.Join(filepath.Dir(reparsePath), target), nil
		}
		return target, nil

	default:
		return "", fmt.Errorf("unsupported reparse tag 0x%X", tag)
	}
}

func decodeUTF16Slice(buf []byte, byteStart, byteLen, limit int) string {
	if byteLen <= 0 || byteStart < 0 || byteStart+byteLen > limit || byteStart+byteLen > len(buf) {
		return ""
	}
	u16 := make([]uint16, byteLen/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(buf[byteStart+i*2 : byteStart+i*2+2])
	}
	return strings.TrimRight(windows.UTF16ToString(u16), "\x00")
}

// getFinalWindowsPath 使用零权限句柄 + FILE_FLAG_BACKUP_SEMANTICS 调用 GetFinalPathNameByHandle，
// 可在不锁定文件的前提下同时解析符号链接（Symlink）、NTFS 联接点（Junction）、挂载点与 8.3 短文件名。
func getFinalWindowsPath(existingPath string) (string, error) {
	pathPtr, err := windows.UTF16PtrFromString(toLongPathSyntax(existingPath))
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		0, // 无需读写数据权限，仅查询对象路径，兼容被其他进程占用的文件
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)

	// Win32 fileapi.h: FILE_NAME_NORMALIZED (0x0) | VOLUME_NAME_DOS (0x0)
	const flags uint32 = 0x0
	n, err := windows.GetFinalPathNameByHandle(handle, nil, 0, flags)
	if err != nil || n == 0 {
		return "", err
	}
	buf := make([]uint16, n+1)
	written, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), flags)
	if err != nil || written == 0 {
		return "", err
	}
	finalPath := windows.UTF16ToString(buf[:written])
	return finalPath, nil
}

// IsReparsePoint 检测目标路径本身是否为重解析点（符号链接 Symlink、NTFS 目录联接 Junction、挂载点或云同步占位重解析点）。
// 扫描器与清理器遇到重解析点目录时绝不可递归进入其内部。
func IsReparsePoint(path string) (bool, error) {
	norm, err := NormalizeWindowsPath(path)
	if err != nil {
		return false, err
	}
	utf16Path, err := windows.UTF16PtrFromString(toLongPathSyntax(norm))
	if err != nil {
		return false, err
	}
	var data windows.Win32FileAttributeData
	if err := windows.GetFileAttributesEx(utf16Path, windows.GetFileExInfoStandard, (*byte)(unsafePointerFileAttr(&data))); err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return false, os.ErrNotExist
		}
		// 回退到 os.Lstat
		fi, lstatErr := os.Lstat(norm)
		if lstatErr != nil {
			return false, lstatErr
		}
		return fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0, nil
	}
	return data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// expandExistingLongPath 将已存在的前缀部分转换为 Windows 长路径名（消除 PROGRA~1、DOCUME~1 等 8.3 短名绕过）。
func expandExistingLongPath(cleaned string) string {
	existing, suffix := splitDeepestExistingPrefix(cleaned)
	if existing == "" || isDriveRoot(existing) {
		return cleaned
	}
	longPrefix, err := getWindowsLongPath(existing)
	if err != nil || longPrefix == "" {
		return cleaned
	}
	if len(longPrefix) >= 2 && isASCIIAlpha(longPrefix[0]) && longPrefix[1] == ':' {
		longPrefix = strings.ToUpper(longPrefix[:1]) + longPrefix[1:]
	}
	if suffix == "" {
		return longPrefix
	}
	return filepath.Join(longPrefix, suffix)
}

// splitDeepestExistingPrefix 从完整路径向上回溯，找到磁盘上真实存在的最深前缀及剩余相对后缀。
func splitDeepestExistingPrefix(cleaned string) (existing string, suffix string) {
	cur := cleaned
	var tailParts []string
	for {
		if _, err := os.Lstat(toLongPathSyntax(cur)); err == nil {
			if len(tailParts) == 0 {
				return cur, ""
			}
			// 反转拼接 tailParts
			for i, j := 0, len(tailParts)-1; i < j; i, j = i+1, j-1 {
				tailParts[i], tailParts[j] = tailParts[j], tailParts[i]
			}
			return cur, strings.Join(tailParts, `\`)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", cleaned
		}
		base := filepath.Base(cur)
		tailParts = append(tailParts, base)
		cur = parent
	}
}

func getWindowsLongPath(path string) (string, error) {
	inPtr, err := windows.UTF16PtrFromString(toLongPathSyntax(path))
	if err != nil {
		return "", err
	}
	// 第一次调用获取所需缓冲区长度
	n, err := windows.GetLongPathName(inPtr, nil, 0)
	if err != nil || n == 0 {
		return "", err
	}
	buf := make([]uint16, n+1)
	written, err := windows.GetLongPathName(inPtr, &buf[0], uint32(len(buf)))
	if err != nil || written == 0 {
		return "", err
	}
	out := windows.UTF16ToString(buf[:written])
	out = strings.TrimPrefix(out, `\\?\`)
	return filepath.Clean(out), nil
}

func toLongPathSyntax(cleaned string) string {
	if strings.HasPrefix(cleaned, `\\?\`) {
		return cleaned
	}
	return `\\?\` + cleaned
}

func isDriveRoot(p string) bool {
	return len(p) == 3 && isASCIIAlpha(p[0]) && p[1] == ':' && p[2] == '\\'
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func containsInvalidWin32Chars(seg string) bool {
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 32 {
			return true
		}
		switch c {
		case '<', '>', ':', '"', '/', '\\', '|', '?':
			return true
		case '*':
			return true
		}
	}
	return false
}

func isReservedDOSSegment(seg string) bool {
	base := seg
	if dot := strings.IndexByte(seg, '.'); dot >= 0 {
		base = seg[:dot]
	}
	base = strings.ToUpper(strings.TrimSpace(base))
	_, exists := reservedDOSNames[base]
	return exists
}
