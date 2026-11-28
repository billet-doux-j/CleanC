//go:build windows

package procrun

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// DefaultWaitDelay 控制进程取消后等待管道排空的最大宽限期，彻底阻断孙进程继承句柄引发的 Wait 死锁。
	DefaultWaitDelay = 500 * time.Millisecond
	stillActiveCode  = 259 // Win32 STILL_ACTIVE
)

// ResolveSystem32Binary 固定拼接 SystemRoot\System32 下的官方可执行程序绝对路径，防止工作目录同名劫持。
func ResolveSystem32Binary(exeName string) string {
	winRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	return filepath.Join(winRoot, "System32", exeName)
}

// RunHiddenProcessTree 在隐藏控制台窗口且绑定内核 Job Object 的隔离环境中启动外部命令。
// 一旦 ctx 超时或被取消，立即强杀整个子孙进程树（如 Dism.exe -> DismHost.exe）并在 WaitDelay 内强制释放输出管道。
func RunHiddenProcessTree(ctx context.Context, exePath string, args ...string) (output string, exitCode int, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", -1, err
	}

	jobHandle, _ := createKillOnCloseJob()
	killer := &processTreeKiller{
		job: jobHandle,
	}
	defer killer.closeJobOnly()

	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
	}

	// 将 Stdout 与 Stderr 指向同一个 *bytes.Buffer 实例，os/exec 内部会复用单一管道，天然并发安全。
	var combinedBuf bytes.Buffer
	cmd.Stdout = &combinedBuf
	cmd.Stderr = &combinedBuf
	cmd.WaitDelay = DefaultWaitDelay
	cmd.Cancel = func() error {
		killer.terminateAll()
		return nil
	}

	if startErr := cmd.Start(); startErr != nil {
		decoded := strings.TrimSpace(DecodeConsoleBytes(combinedBuf.Bytes()))
		if ctx.Err() != nil {
			return decoded, -1, ctx.Err()
		}
		return decoded, -1, startErr
	}

	killer.bindRootProcess(cmd.Process)

	// 防御 Start 与绑定 Job 极短窗口期内 ctx 恰好取消的竞态
	if ctx.Err() != nil {
		killer.terminateAll()
	}

	waitErr := cmd.Wait()
	decoded := strings.TrimSpace(DecodeConsoleBytes(combinedBuf.Bytes()))

	if ctx.Err() != nil {
		killer.terminateAll()
		return decoded, -1, ctx.Err()
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return decoded, exitErr.ExitCode(), waitErr
		}
		return decoded, -1, waitErr
	}
	return decoded, 0, nil
}

// IsProcessAlive 检测指定 PID 的进程当前是否仍处于运行态（STILL_ACTIVE），用于测试验证子孙进程已被彻底强杀。
func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActiveCode
}

// DecodeConsoleBytes 将 Windows 命令行输出字节安全转换为 UTF-8（兼容中文 Windows CP936/GBK 与 UTF-8）。
func DecodeConsoleBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	const cpACP uint32 = 0
	n, err := windows.MultiByteToWideChar(cpACP, 0, &raw[0], int32(len(raw)), nil, 0)
	if err != nil || n <= 0 {
		return string(raw)
	}
	buf := make([]uint16, n)
	written, err := windows.MultiByteToWideChar(cpACP, 0, &raw[0], int32(len(raw)), &buf[0], n)
	if err != nil || written <= 0 {
		return string(raw)
	}
	return windows.UTF16ToString(buf[:written])
}

type processTreeKiller struct {
	mu      sync.Mutex
	job     windows.Handle
	proc    *os.Process
	rootPID uint32
}

func (k *processTreeKiller) bindRootProcess(proc *os.Process) {
	if proc == nil || proc.Pid <= 0 {
		return
	}
	pid := uint32(proc.Pid)

	k.mu.Lock()
	k.proc = proc
	k.rootPID = pid
	job := k.job
	k.mu.Unlock()

	if job != 0 {
		assignPIDToJob(job, pid)
		// 同时把 Start 瞬间可能已派生的子孙进程一并纳入 Job Object
		for _, childPID := range collectDescendantPIDs(pid) {
			assignPIDToJob(job, childPID)
		}
	}
}

func (k *processTreeKiller) terminateAll() {
	k.mu.Lock()
	job := k.job
	k.job = 0
	proc := k.proc
	rootPID := k.rootPID
	k.mu.Unlock()

	// 1. 先采集当前存活的子孙 PID 快照，防止根进程退出后父子链断裂漏杀逃逸进程
	var descendants []uint32
	if rootPID != 0 {
		descendants = collectDescendantPIDs(rootPID)
	}

	// 2. 通过内核 Job Object 原子终止作业内全部进程树
	if job != 0 {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
	}

	// 3. 兜底遍历进程快照强杀所有子孙进程与根进程本身
	for i := len(descendants) - 1; i >= 0; i-- {
		terminatePID(descendants[i])
	}
	if rootPID != 0 {
		terminatePID(rootPID)
	}
	if proc != nil {
		_ = proc.Kill()
	}
}

func (k *processTreeKiller) closeJobOnly() {
	k.mu.Lock()
	job := k.job
	k.job = 0
	k.mu.Unlock()

	if job != 0 {
		// 配置了 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE，关闭句柄同时会自动清理任何残留孤儿进程
		_ = windows.CloseHandle(job)
	}
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func assignPIDToJob(job windows.Handle, pid uint32) {
	if job == 0 || pid == 0 {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.AssignProcessToJobObject(job, h)
}

func terminatePID(pid uint32) {
	if pid == 0 {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.TerminateProcess(h, 1)
}

func collectDescendantPIDs(rootPID uint32) []uint32 {
	if rootPID == 0 {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}

	childrenMap := make(map[uint32][]uint32, 64)
	for {
		if pe.ProcessID != 0 && pe.ProcessID != pe.ParentProcessID {
			childrenMap[pe.ParentProcessID] = append(childrenMap[pe.ParentProcessID], pe.ProcessID)
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}

	visited := map[uint32]struct{}{rootPID: {}}
	queue := []uint32{rootPID}
	var out []uint32

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range childrenMap[cur] {
			if _, seen := visited[ch]; seen {
				continue
			}
			visited[ch] = struct{}{}
			out = append(out, ch)
			queue = append(queue, ch)
		}
	}
	return out
}
