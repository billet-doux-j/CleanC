package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ConfigFileName 为默认保存在可执行程序同级目录下的配置文件名。
const ConfigFileName = "config.json"

// DeleteMode 定义文件清理删除模式。
type DeleteMode string

const (
	// DeleteModePermanent 默认直接彻底删除。
	DeleteModePermanent DeleteMode = "permanent"
	// DeleteModeRecycleBin 缓冲模式：先移入 Windows 回收站。
	DeleteModeRecycleBin DeleteMode = "recycle_bin"
)

// ScheduleFrequency 定义自动静默清理的执行周期。
type ScheduleFrequency string

const (
	ScheduleWeekly  ScheduleFrequency = "weekly"
	ScheduleMonthly ScheduleFrequency = "monthly"
)

// CleanLevel 定义自动清理允许执行的清理层级。
type CleanLevel string

const (
	// CleanLevelSafe 定时任务唯一允许的安全清理层级（硬约束：严禁后台静默执行深度风险项）。
	CleanLevelSafe CleanLevel = "safe"
)

// DeepCleanSettings 对应首次启动引导与【设置】中的系统级深度瘦身能力总开关（默认全部开启，代表允许在主界面展示并供用户按需手动勾选）。
type DeepCleanSettings struct {
	EnableWindowsUpdateCleanup bool `json:"enableWindowsUpdateCleanup"` // 清理 C:\Windows\SoftwareDistribution\Download
	EnableDISMCleanup          bool `json:"enableDismCleanup"`          // 调用 Dism.exe 清理 WinSxS 冗余组件
	EnableHibernationManager   bool `json:"enableHibernationManager"`   // 允许通过 powercfg -h off/on 管理 hiberfil.sys
}

// AutoCleanSchedule 对应基于 Windows 任务计划程序（schtasks）的定时自动清理配置（默认关闭，绝不添加开机自启或常驻托盘）。
type AutoCleanSchedule struct {
	Enabled    bool              `json:"enabled"`    // 默认 false
	Frequency  ScheduleFrequency `json:"frequency"`  // "weekly" | "monthly"
	Level      CleanLevel        `json:"level"`      // 强制锁定为 "safe"
	DayOfWeek  string            `json:"dayOfWeek"`  // 每周触发日：MON..SUN，默认 "SUN"
	DayOfMonth int               `json:"dayOfMonth"` // 每月触发日：1..28，默认 1
	StartTime  string            `json:"startTime"`  // 24 小时制 HH:MM，默认 "12:30"
}

// AppConfig 表示 CleanC 的完整持久化配置结构。
type AppConfig struct {
	Version        int               `json:"version"`
	FirstRun       bool              `json:"firstRun"`       // 首次运行或尚未完成 Onboarding 时为 true
	DeleteMode     DeleteMode        `json:"deleteMode"`     // "permanent"（默认）或 "recycle_bin"
	EnableAuditLog bool              `json:"enableAuditLog"` // 是否每次清理生成 logs/*.log 审计文件（默认 true）
	DeepClean      DeepCleanSettings `json:"deepClean"`
	AutoClean      AutoCleanSchedule `json:"autoClean"`
	UpdatedAt      string            `json:"updatedAt,omitempty"`
}

// DefaultConfig 返回符合产品需求规范的初始默认配置：
//   - FirstRun = true（触发首次启动深色引导向导）
//   - 深度瘦身三项能力开关默认开启
//   - 定时自动清理默认关闭（周期预设 weekly，清理级别强制 safe）
//   - 删除模式默认直接彻底删除（permanent），清理日志默认开启
func DefaultConfig() AppConfig {
	return AppConfig{
		Version:        1,
		FirstRun:       true,
		DeleteMode:     DeleteModePermanent,
		EnableAuditLog: true,
		DeepClean: DeepCleanSettings{
			EnableWindowsUpdateCleanup: true,
			EnableDISMCleanup:          true,
			EnableHibernationManager:   true,
		},
		AutoClean: AutoCleanSchedule{
			Enabled:    false,
			Frequency:  ScheduleWeekly,
			Level:      CleanLevelSafe,
			DayOfWeek:  "SUN",
			DayOfMonth: 1,
			StartTime:  "12:30",
		},
	}
}

var validDaysOfWeek = map[string]struct{}{
	"MON": {}, "TUE": {}, "WED": {}, "THU": {}, "FRI": {}, "SAT": {}, "SUN": {},
}

// Sanitize 校验并回填所有枚举及边界字段，确保任何外部手工编辑或前端传入的异常值均收敛为合法安全值。
func (c *AppConfig) Sanitize() {
	if c.Version <= 0 {
		c.Version = 1
	}
	switch c.DeleteMode {
	case DeleteModePermanent, DeleteModeRecycleBin:
	default:
		c.DeleteMode = DeleteModePermanent
	}

	switch c.AutoClean.Frequency {
	case ScheduleWeekly, ScheduleMonthly:
	default:
		c.AutoClean.Frequency = ScheduleWeekly
	}

	// 硬安全红线：定时自动清理级别永远只允许为安全清理项（safe）
	c.AutoClean.Level = CleanLevelSafe

	dow := strings.ToUpper(strings.TrimSpace(c.AutoClean.DayOfWeek))
	if _, ok := validDaysOfWeek[dow]; !ok {
		dow = "SUN"
	}
	c.AutoClean.DayOfWeek = dow

	if c.AutoClean.DayOfMonth < 1 || c.AutoClean.DayOfMonth > 28 {
		c.AutoClean.DayOfMonth = 1
	}

	if !isValidHHMM(c.AutoClean.StartTime) {
		c.AutoClean.StartTime = "12:30"
	}
}

func isValidHHMM(s string) bool {
	if len(s) != 5 || s[2] != ':' {
		return false
	}
	hh := (int(s[0]-'0') * 10) + int(s[1]-'0')
	mm := (int(s[3]-'0') * 10) + int(s[4]-'0')
	for _, idx := range []int{0, 1, 3, 4} {
		if s[idx] < '0' || s[idx] > '9' {
			return false
		}
	}
	return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59
}

// Manager 负责管理程序同级 config.json 的并发安全读取、缓存与原子落盘。
type Manager struct {
	mu         sync.RWMutex
	configPath string
	cached     *AppConfig
}

// NewManager 在指定基准目录（通常为可执行文件所在目录）创建配置管理器。
func NewManager(baseDir string) (*Manager, error) {
	if strings.TrimSpace(baseDir) == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("config: failed to resolve executable path: %w", err)
		}
		baseDir = filepath.Dir(exe)
	}
	absDir, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("config: invalid base directory %q: %w", baseDir, err)
	}
	return &Manager{
		configPath: filepath.Join(absDir, ConfigFileName),
	}, nil
}

// ConfigPath 返回本地 config.json 的完整绝对路径。
func (m *Manager) ConfigPath() string {
	return m.configPath
}

// Exists 检查磁盘上 config.json 是否已存在。
func (m *Manager) Exists() bool {
	_, err := os.Stat(m.configPath)
	return err == nil
}

// Load 读取本地 config.json：
//   - 若文件尚不存在：不提前落盘（保证用户未完成引导向导即关闭软件时下次仍弹引导页），返回 DefaultConfig()（FirstRun=true）；
//   - 若文件存在但缺少部分新增字段：以 DefaultConfig() 为基底合并反序列化并执行 Sanitize()；
//   - 若 JSON 格式损坏：自动将损坏文件重命名备份为 config.json.corrupt.<timestamp> 并回退到 DefaultConfig()（FirstRun=true）。
func (m *Manager) Load() (AppConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(m.configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			def := DefaultConfig()
			m.cached = &def
			return def, nil
		}
		return DefaultConfig(), fmt.Errorf("config: read %q failed: %w", m.configPath, err)
	}

	cfg := DefaultConfig()
	if unmarshalErr := json.Unmarshal(data, &cfg); unmarshalErr != nil {
		// 备份损坏的配置文件并安全回退，绝不导致主程序崩溃
		backupPath := fmt.Sprintf("%s.corrupt.%s", m.configPath, time.Now().Format("20060102_150405"))
		_ = os.Rename(m.configPath, backupPath)
		fallback := DefaultConfig()
		m.cached = &fallback
		return fallback, nil
	}

	cfg.Sanitize()
	m.cached = &cfg
	return cfg, nil
}

// IsFirstRun 检测当前是否处于首次运行待引导状态（config.json 不存在，或文件中 firstRun == true）。
func (m *Manager) IsFirstRun() (bool, error) {
	if !m.Exists() {
		return true, nil
	}
	cfg, err := m.Load()
	if err != nil {
		return true, err
	}
	return cfg.FirstRun, nil
}

// Save 校验并原子写入配置到 config.json（先写入临时文件并刷盘，再原子重命名替换目标文件）。
func (m *Manager) Save(cfg AppConfig) (AppConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg.Sanitize()
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)

	dir := filepath.Dir(m.configPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return cfg, fmt.Errorf("config: mkdir %q failed: %w", dir, err)
	}

	payload, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return cfg, fmt.Errorf("config: marshal failed: %w", err)
	}
	payload = append(payload, '\n')

	tmpPath := m.configPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return cfg, fmt.Errorf("config: create temp file failed: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return cfg, fmt.Errorf("config: write temp file failed: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return cfg, fmt.Errorf("config: sync temp file failed: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return cfg, fmt.Errorf("config: close temp file failed: %w", err)
	}

	if err := os.Rename(tmpPath, m.configPath); err != nil {
		_ = os.Remove(tmpPath)
		return cfg, fmt.Errorf("config: atomic rename to %q failed: %w", m.configPath, err)
	}

	savedCopy := cfg
	m.cached = &savedCopy
	return cfg, nil
}

// CompleteOnboarding 将用户首次引导确认的配置持久化，并标记 FirstRun = false。
func (m *Manager) CompleteOnboarding(cfg AppConfig) (AppConfig, error) {
	cfg.FirstRun = false
	return m.Save(cfg)
}
