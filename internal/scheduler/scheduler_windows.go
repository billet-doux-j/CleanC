//go:build windows

package scheduler

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"cleanc/internal/config"
	"cleanc/internal/procrun"
	"cleanc/internal/safety"
)

const (
	// DefaultTaskName 为 CleanC 在 Windows 任务计划程序中注册的唯一任务名称。
	DefaultTaskName = "CleanC_AutoSafeClean"
	// SilentCleanArg 为计划任务触发 CleanC 单次静默安全清理后立即退出的专用 CLI 参数。
	SilentCleanArg = "--silent-safe-clean"
	// defaultCmdTimeout 限制单次 schtasks 调用超时时间，防止极端系统服务卡死阻塞界面。
	defaultCmdTimeout = 15 * time.Second
)

var (
	// ErrAdminRequired 表示注册最高权限计划任务需要管理员权限。
	ErrAdminRequired = errors.New("scheduler: administrator privileges are required to register scheduled cleanup task")
	// ErrInvalidExecutablePath 表示当前可执行程序路径非法，拒绝拼接到计划任务命令中。
	ErrInvalidExecutablePath = errors.New("scheduler: invalid executable path")
)

// TaskStatus 描述当前任务计划程序中 CleanC 定时任务的真实注册状态。
type TaskStatus struct {
	TaskName    string `json:"taskName"`
	Registered  bool   `json:"registered"`
	NextRunTime string `json:"nextRunTime,omitempty"`
	StatusText  string `json:"statusText,omitempty"`
}

// CommandRunner 抽象外部命令执行器，便于单元测试无副作用验证全部 schtasks 参数构造与异常分支。
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (output string, exitCode int, err error)
}

type windowsHiddenRunner struct{}

func (windowsHiddenRunner) Run(ctx context.Context, name string, args ...string) (string, int, error) {
	return procrun.RunHiddenProcessTree(ctx, name, args...)
}

// Manager 负责 CleanC 定时静默安全清理任务的注册、查询、同步与卸载。
type Manager struct {
	taskName   string
	exePath    string
	cmdTimeout time.Duration
	runner     CommandRunner
	adminCheck func() bool
}

// Option 用于在测试或特殊部署场景定制 Manager。
type Option func(*Manager)

// WithTaskName 自定义任务计划名称（主要用于测试隔离）。
func WithTaskName(name string) Option {
	return func(m *Manager) {
		if strings.TrimSpace(name) != "" {
			m.taskName = strings.TrimSpace(name)
		}
	}
}

// WithExecutablePath 指定任务触发的可执行文件绝对路径。
func WithExecutablePath(exe string) Option {
	return func(m *Manager) {
		m.exePath = exe
	}
}

// WithRunner 注入自定义命令执行器（用于单元测试）。
func WithRunner(r CommandRunner) Option {
	return func(m *Manager) {
		if r != nil {
			m.runner = r
		}
	}
}

// WithAdminCheck 注入自定义管理员权限检测函数（用于单元测试）。
func WithAdminCheck(fn func() bool) Option {
	return func(m *Manager) {
		if fn != nil {
			m.adminCheck = fn
		}
	}
}

// WithCommandTimeout 自定义单次 schtasks 子进程超时阈值（用于边界超时与强杀测试）。
func WithCommandTimeout(d time.Duration) Option {
	return func(m *Manager) {
		if d > 0 {
			m.cmdTimeout = d
		}
	}
}

// NewManager 创建 Windows 任务计划管理器。
func NewManager(opts ...Option) (*Manager, error) {
	exe, _ := os.Executable()
	m := &Manager{
		taskName:   DefaultTaskName,
		exePath:    exe,
		cmdTimeout: defaultCmdTimeout,
		runner:     windowsHiddenRunner{},
		adminCheck: safety.IsAdmin,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}

	normExe, err := safety.NormalizeWindowsPath(m.exePath)
	if err != nil || strings.ContainsRune(normExe, '"') {
		return nil, fmt.Errorf("%w: %q", ErrInvalidExecutablePath, m.exePath)
	}
	m.exePath = normExe
	return m, nil
}

// TaskName 返回计划任务名称。
func (m *Manager) TaskName() string {
	return m.taskName
}

// Sync 根据用户配置自动同步 Windows 任务计划状态：
//   - 当 cfg.Enabled == true 时创建或覆盖更新（/F）每周/每月安全清理任务；
//   - 当 cfg.Enabled == false 时幂等卸载已存在的计划任务。
func (m *Manager) Sync(cfg config.AutoCleanSchedule) error {
	return m.SyncContext(context.Background(), cfg)
}

// SyncContext 支持携带上游取消上下文同步 Windows 任务计划状态。
func (m *Manager) SyncContext(ctx context.Context, cfg config.AutoCleanSchedule) error {
	cfgCopy := config.AppConfig{AutoClean: cfg}
	cfgCopy.Sanitize()
	if cfgCopy.AutoClean.Enabled {
		return m.RegisterContext(ctx, cfgCopy.AutoClean)
	}
	return m.UnregisterContext(ctx)
}

// Register 在 Windows 任务计划程序中注册或更新每周/每月安全静默清理任务。
// 绝不注册 ONLOGON / ONSTART，仅支持 WEEKLY 与 MONTHLY，且执行参数硬编码固定为 `--silent-safe-clean`。
func (m *Manager) Register(sched config.AutoCleanSchedule) error {
	return m.RegisterContext(context.Background(), sched)
}

// RegisterContext 支持上下文取消与进程树超时强杀的任务计划注册。
func (m *Manager) RegisterContext(parentCtx context.Context, sched config.AutoCleanSchedule) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if !m.adminCheck() {
		return ErrAdminRequired
	}

	appCfg := config.AppConfig{AutoClean: sched}
	appCfg.Sanitize()
	cleanSched := appCfg.AutoClean

	// 构造 /TR 命令：`"<NormalizedExePath>" --silent-safe-clean`
	taskRun := fmt.Sprintf(`"%s" %s`, m.exePath, SilentCleanArg)

	args := []string{
		"/Create",
		"/TN", m.taskName,
		"/TR", taskRun,
	}

	switch cleanSched.Frequency {
	case config.ScheduleMonthly:
		args = append(args,
			"/SC", "MONTHLY",
			"/D", strconv.Itoa(cleanSched.DayOfMonth),
			"/ST", cleanSched.StartTime,
		)
	default:
		args = append(args,
			"/SC", "WEEKLY",
			"/D", cleanSched.DayOfWeek,
			"/ST", cleanSched.StartTime,
		)
	}

	// /RL HIGHEST 使用最高权限执行以便静默清理 C:\Windows\Temp，/F 覆盖同名旧计划
	args = append(args, "/RL", "HIGHEST", "/F")

	ctx, cancel := context.WithTimeout(parentCtx, m.timeout())
	defer cancel()

	schtasksExe := procrun.ResolveSystem32Binary("schtasks.exe")
	out, _, err := m.runner.Run(ctx, schtasksExe, args...)
	if err != nil {
		return fmt.Errorf("scheduler: schtasks /Create failed: %w (output: %s)", err, out)
	}
	return nil
}

// Unregister 从 Windows 任务计划程序中移除 CleanC 定时任务（若本来未注册则幂等返回 nil）。
func (m *Manager) Unregister() error {
	return m.UnregisterContext(context.Background())
}

// UnregisterContext 支持上下文取消与进程树超时强杀的任务计划幂等卸载。
func (m *Manager) UnregisterContext(parentCtx context.Context) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	status, err := m.QueryStatusContext(parentCtx)
	if err != nil {
		return err
	}
	if !status.Registered {
		return nil
	}
	if !m.adminCheck() {
		return ErrAdminRequired
	}

	ctx, cancel := context.WithTimeout(parentCtx, m.timeout())
	defer cancel()

	schtasksExe := procrun.ResolveSystem32Binary("schtasks.exe")
	out, _, delErr := m.runner.Run(ctx, schtasksExe, "/Delete", "/TN", m.taskName, "/F")
	if delErr != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("scheduler: schtasks /Delete aborted: %w (output: %s)", ctx.Err(), out)
		}
		// 若并发场景下已被删除，复查一次确保幂等
		recheck, qErr := m.QueryStatusContext(parentCtx)
		if qErr == nil && !recheck.Registered {
			return nil
		}
		return fmt.Errorf("scheduler: schtasks /Delete failed: %w (output: %s)", delErr, out)
	}
	return nil
}

// QueryStatus 查询任务计划程序中是否已存在 CleanC_AutoSafeClean 任务及其下次运行时间。
func (m *Manager) QueryStatus() (TaskStatus, error) {
	return m.QueryStatusContext(context.Background())
}

// QueryStatusContext 支持上下文取消与进程树超时强杀的任务计划查询。
func (m *Manager) QueryStatusContext(parentCtx context.Context) (TaskStatus, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, m.timeout())
	defer cancel()

	schtasksExe := procrun.ResolveSystem32Binary("schtasks.exe")
	out, exitCode, err := m.runner.Run(ctx, schtasksExe, "/Query", "/TN", m.taskName, "/FO", "CSV", "/NH")
	if err != nil {
		// 严格区分“超时/取消（exitCode == -1 或 ctx.Err() != nil）”与“任务未注册（schtasks 正常退出码 > 0）”
		if exitCode > 0 && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			return TaskStatus{
				TaskName:   m.taskName,
				Registered: false,
			}, nil
		}
		return TaskStatus{TaskName: m.taskName}, fmt.Errorf("scheduler: schtasks /Query failed: %w (output: %s)", err, out)
	}

	status := TaskStatus{
		TaskName:   m.taskName,
		Registered: true,
	}

	// CSV /NH 输出格式：`"TaskName","Next Run Time","Status"`
	firstLine := out
	if idx := strings.IndexAny(out, "\r\n"); idx >= 0 {
		firstLine = out[:idx]
	}
	r := csv.NewReader(strings.NewReader(firstLine))
	if fields, parseErr := r.Read(); parseErr == nil && len(fields) >= 3 {
		status.NextRunTime = strings.TrimSpace(fields[1])
		status.StatusText = strings.TrimSpace(fields[2])
	}
	return status, nil
}

func (m *Manager) timeout() time.Duration {
	if m.cmdTimeout > 0 {
		return m.cmdTimeout
	}
	return defaultCmdTimeout
}
