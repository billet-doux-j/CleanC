//go:build windows

package safety

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// unsafePointerFileAttr 将 Win32FileAttributeData 结构体指针转换为 GetFileAttributesEx 所需的 *byte。
func unsafePointerFileAttr(data *windows.Win32FileAttributeData) unsafe.Pointer {
	return unsafe.Pointer(data)
}
