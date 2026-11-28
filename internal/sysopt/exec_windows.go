//go:build windows

package sysopt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"cleanc/internal/procrun"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	// ErrAdminRequired 表示执行系统级深度瘦身动作需要 Windows 管理员权限。
	ErrAdminRequired = errors.New("sysopt: administrator privileges are required for system-level deep cleanup")
	// ErrDeepCleanConfirmationRequired 表示包含深度清理项但未通过前端二次风险确认。
	ErrDeepCleanConfirmationRequired = errors.New("sysopt: explicit risk confirmation is required before executing deep cleanup items")
	// ErrFeatureDisabledInConfig 表示该系统级瘦身能力已在引导向导或【设置】中被用户关闭。
	ErrFeatureDisabledInConfig = errors.New("sysopt: this deep cleanup capability is disabled in settings")
)

// CommandRunner 抽象系统命令执行接口，支持超时取消、隐藏黑框与单元测试桩替换。
type CommandRunner interface {
	Run(ctx context.Context, exePath string, args ...string) (output string, exitCode int, err error)
}

type hiddenSystemRunner struct{}

func (hiddenSystemRunner) Run(ctx context.Context, exePath string, args ...string) (string, int, error) {
	return procrun.RunHiddenProcessTree(ctx, exePath, args...)
}

// ServiceController 抽象 Windows 服务启停控制，用于在清理更新缓存/传递优化缓存前后安全暂停与恢复服务。
type ServiceController interface {
	// StopIfRunning 若指定服务当前处于运行态则请求停止并等待就绪，返回 wasRunning=true 以便清理后按原样恢复。
	StopIfRunning(ctx context.Context, serviceName string) (wasRunning bool, err error)
	// StartService 重新启动先前处于运行态的服务。
	StartService(ctx context.Context, serviceName string) error
}

type winSCMController struct{}

func (winSCMController) StopIfRunning(ctx context.Context, serviceName string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return false, err
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return false, err
	}
	if st.State == svc.Stopped {
		return false, nil
	}

	if st.State == svc.Running || st.State == svc.Paused {
		if _, err := s.Control(svc.Stop); err != nil {
			return true, err
		}
	}

	// 等待服务进入 Stopped 状态（最长受 ctx 控制，默认 15s）
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-ticker.C:
			cur, qErr := s.Query()
			if qErr != nil {
				return true, qErr
			}
			if cur.State == svc.Stopped {
				return true, nil
			}
		}
	}
}

func (winSCMController) StartService(_ context.Context, serviceName string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()

	st, err := s.Query()
	if err == nil && (st.State == svc.Running || st.State == svc.StartPending) {
		return nil
	}
	return s.Start()
}

// resolveSystem32Binary 固定拼接 SystemRoot\System32 下的官方可执行程序绝对路径，防止当前工作目录同名二进制劫持。
func resolveSystem32Binary(exeName string) string {
	return procrun.ResolveSystem32Binary(exeName)
}

// queryLockedSystemFileSize 在不打开文件数据句柄的前提下，通过 GetFileAttributesEx + FindFirstFile 双路径读取
// 被 NT 内核独占锁定的系统文件（如 C:\hiberfil.sys、C:\pagefile.sys）的存在状态与精确 64 位体积。
func queryLockedSystemFileSize(absPath string) (exists bool, sizeBytes int64) {
	longPath := absPath
	if !strings.HasPrefix(longPath, `\\?\`) {
		longPath = `\\?\` + longPath
	}
	ptr, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		return false, 0
	}

	var attrData windows.Win32FileAttributeData
	if err := windows.GetFileAttributesEx(ptr, windows.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&attrData))); err == nil {
		if attrData.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return false, 0
		}
		sz := (uint64(attrData.FileSizeHigh) << 32) | uint64(attrData.FileSizeLow)
		return true, int64(sz)
	}

	// 当 GetFileAttributesEx 对 hiberfil.sys 返回 ERROR_SHARING_VIOLATION 时，FindFirstFile 可直接从父目录 MFT 索引读取精确大小
	var findData windows.Win32finddata
	handle, fErr := windows.FindFirstFile(ptr, &findData)
	if fErr != nil {
		return false, 0
	}
	_ = windows.FindClose(handle)
	if findData.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return false, 0
	}
	sz := (uint64(findData.FileSizeHigh) << 32) | uint64(findData.FileSizeLow)
	return true, int64(sz)
}

func decodeConsoleBytes(raw []byte) string {
	return procrun.DecodeConsoleBytes(raw)
}

func formatCommandFailure(action string, err error, output string) error {
	if output == "" {
		return fmt.Errorf("sysopt: %s failed: %w", action, err)
	}
	return fmt.Errorf("sysopt: %s failed: %w (output: %s)", action, err, output)
}
