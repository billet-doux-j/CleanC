package logger

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// LogsDirName 为默认保存在程序同级目录下的审计日志文件夹名称。
const LogsDirName = "logs"

// SessionOptions 定义启动一次清理审计会话的元信息。
type SessionOptions struct {
	Enabled    bool   // 用户是否开启生成本地 .log 文件（关闭时仅统计内存汇总，不写磁盘）
	Trigger    string // 触发来源："manual_ui" | "scheduled_silent" | "analyzer_single"
	DeleteMode string // 删除模式："permanent" | "recycle_bin"
	Level      string // 清理范围："safe" | "safe+deep" | "single_item"
	IsAdmin    bool   // 当前是否具备管理员权限
}

// SessionSummary 汇总单次清理会话的统计结果，可直接返回给前端展示。
type SessionSummary struct {
	SessionID    string `json:"sessionId"`
	LogFilePath  string `json:"logFilePath,omitempty"` // 若 Enabled=false 则为空字符串
	StartedAt    string `json:"startedAt"`
	EndedAt      string `json:"endedAt"`
	DurationMs   int64  `json:"durationMs"`
	DeletedCount int    `json:"deletedCount"`
	SkippedCount int    `json:"skippedCount"`
	SystemCount  int    `json:"systemCount"`
	FreedBytes   int64  `json:"freedBytes"`
	FreedHuman   string `json:"freedHuman"`
}

// LogFileInfo 描述 logs/ 目录下的单个历史审计日志文件元数据。
type LogFileInfo struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	ModTime   string `json:"modTime"`
}

// Manager 负责管理 logs/ 目录、创建清理审计会话、列举日志文件及打开日志文件夹。
type Manager struct {
	logsDir string
}

// NewManager 基于可执行文件所在目录（或自定义 baseDir）创建日志管理器。
func NewManager(baseDir string) (*Manager, error) {
	if strings.TrimSpace(baseDir) == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("logger: failed to resolve executable path: %w", err)
		}
		baseDir = filepath.Dir(exe)
	}
	absDir, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("logger: invalid base directory %q: %w", baseDir, err)
	}
	return &Manager{
		logsDir: filepath.Join(absDir, LogsDirName),
	}, nil
}

// LogsDir 返回审计日志目录绝对路径（`...\logs`）。
func (m *Manager) LogsDir() string {
	return m.logsDir
}

// EnsureDir 确保 logs/ 目录已创建。
func (m *Manager) EnsureDir() error {
	return os.MkdirAll(m.logsDir, 0o755)
}

// StartSession 开启一次新的清理审计日志会话，并发安全。
// 当 opts.Enabled == false 时，返回不落盘的内存统计会话，不创建任何 .log 文件。
func (m *Manager) StartSession(opts SessionOptions) (*Session, error) {
	now := time.Now()
	sessID := now.Format("20060102-150405")
	s := &Session{
		id:        sessID,
		startedAt: now,
		opts:      opts,
	}

	if !opts.Enabled {
		return s, nil
	}

	if err := m.EnsureDir(); err != nil {
		return nil, fmt.Errorf("logger: create logs dir %q failed: %w", m.logsDir, err)
	}

	filePath, f, err := createUniqueLogFile(m.logsDir, now)
	if err != nil {
		return nil, err
	}
	s.file = f
	s.filePath = filePath

	header := fmt.Sprintf(
		"# CleanC Structured Cleanup Audit Log\n"+
			"# session_id=%s | started_at=%s | trigger=%s | delete_mode=%s | level=%s | is_admin=%t\n"+
			"%s\n",
		sessID,
		now.Format(time.RFC3339),
		sanitizeValue(opts.Trigger, "manual_ui"),
		sanitizeValue(opts.DeleteMode, "permanent"),
		sanitizeValue(opts.Level, "safe"),
		opts.IsAdmin,
		strings.Repeat("-", 96),
	)
	_, _ = s.file.WriteString(header)
	return s, nil
}

// ListLogs 按修改时间倒序（最新在前）列出 logs/ 目录下的所有 .log 审计文件。
func (m *Manager) ListLogs() ([]LogFileInfo, error) {
	entries, err := os.ReadDir(m.logsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []LogFileInfo{}, nil
		}
		return nil, fmt.Errorf("logger: read logs dir failed: %w", err)
	}

	type itemWithTime struct {
		info LogFileInfo
		ts   time.Time
	}
	var items []itemWithTime
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".log") {
			continue
		}
		fi, statErr := entry.Info()
		if statErr != nil {
			continue
		}
		items = append(items, itemWithTime{
			info: LogFileInfo{
				Name:      entry.Name(),
				Path:      filepath.Join(m.logsDir, entry.Name()),
				SizeBytes: fi.Size(),
				ModTime:   fi.ModTime().Format(time.RFC3339),
			},
			ts: fi.ModTime(),
		})
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].ts.After(items[j].ts)
	})

	result := make([]LogFileInfo, len(items))
	for i := range items {
		result[i] = items[i].info
	}
	return result, nil
}

// ReadLogContent 安全读取 logs/ 目录下指定单文件名的日志文本（最多截取末尾 64KB 供界面快速预览，严格拦截路径穿越）。
func (m *Manager) ReadLogContent(fileName string) (string, error) {
	cleanName := strings.TrimSpace(fileName)
	if cleanName == "" || filepath.Base(cleanName) != cleanName || strings.ContainsAny(cleanName, `/\`) {
		return "", fmt.Errorf("logger: invalid log filename %q", fileName)
	}
	if !strings.EqualFold(filepath.Ext(cleanName), ".log") {
		return "", fmt.Errorf("logger: only .log files may be read")
	}

	target := filepath.Join(m.logsDir, cleanName)
	data, err := os.ReadFile(target)
	if err != nil {
		return "", fmt.Errorf("logger: read %q failed: %w", cleanName, err)
	}
	const maxPreviewBytes = 64 * 1024
	if len(data) > maxPreviewBytes {
		tail := string(data[len(data)-maxPreviewBytes:])
		return "# [日志体积较大，当前仅截取末尾 64 KB 预览；完整内容请点击“打开日志目录”查看]\n" + tail, nil
	}
	return string(data), nil
}

// OpenDirectory 确保 logs/ 目录存在并在 Windows 资源管理器中打开该文件夹。
func (m *Manager) OpenDirectory() error {
	if err := m.EnsureDir(); err != nil {
		return fmt.Errorf("logger: ensure logs dir failed: %w", err)
	}
	cmd := exec.Command("explorer.exe", m.logsDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("logger: launch explorer for %q failed: %w", m.logsDir, err)
	}
	return nil
}

// Session 表示一次正在进行中的清理审计日志会话，支持多协程并发写入。
type Session struct {
	mu           sync.Mutex
	id           string
	startedAt    time.Time
	opts         SessionOptions
	file         *os.File
	filePath     string
	closed       bool
	deletedCount int
	skippedCount int
	systemCount  int
	freedBytes   int64
}

// FilePath 返回当前会话对应的 .log 文件完整路径（若未开启文件日志则返回空字符串）。
func (s *Session) FilePath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.filePath
}

// RecordDeleted 记录一条成功删除（或成功移入回收站）的文件/目录及释放字节数。
func (s *Session) RecordDeleted(category, targetPath string, freedBytes int64) {
	if freedBytes < 0 {
		freedBytes = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}

	s.deletedCount++
	s.freedBytes += freedBytes

	if s.file != nil {
		line := fmt.Sprintf(
			"%s | DELETED | category=%q | bytes=%d | size=%q | path=%q\n",
			time.Now().Format(time.RFC3339),
			category,
			freedBytes,
			FormatBytes(freedBytes),
			targetPath,
		)
		_, _ = s.file.WriteString(line)
	}
}

// RecordSkipped 记录一条因进程锁定占用、无权限或白名单保护而安全跳过的文件及原因。
func (s *Session) RecordSkipped(category, targetPath, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}

	s.skippedCount++

	if s.file != nil {
		line := fmt.Sprintf(
			"%s | SKIPPED | category=%q | reason=%q | path=%q\n",
			time.Now().Format(time.RFC3339),
			category,
			sanitizeSingleLine(reason),
			targetPath,
		)
		_, _ = s.file.WriteString(line)
	}
}

// RecordSystemAction 记录系统级瘦身操作（如 DISM 组件清理、Windows Update 服务缓存清理、powercfg 休眠文件变更）。
func (s *Session) RecordSystemAction(action, detail string, freedBytes int64, actionErr error) {
	if freedBytes < 0 {
		freedBytes = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}

	s.systemCount++
	s.freedBytes += freedBytes

	if s.file != nil {
		status := "SYS_OK"
		errText := ""
		if actionErr != nil {
			status = "SYS_SKIP"
			errText = fmt.Sprintf(" | error=%q", sanitizeSingleLine(actionErr.Error()))
		}
		line := fmt.Sprintf(
			"%s | %s | action=%q | bytes=%d | size=%q | detail=%q%s\n",
			time.Now().Format(time.RFC3339),
			status,
			action,
			freedBytes,
			FormatBytes(freedBytes),
			sanitizeSingleLine(detail),
			errText,
		)
		_, _ = s.file.WriteString(line)
	}
}

// Snapshot 读取当前会话的实时统计快照（不关闭日志文件句柄，供多阶段组合清理中间聚合使用）。
func (s *Session) Snapshot() SessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	dur := now.Sub(s.startedAt).Milliseconds()
	if dur < 0 {
		dur = 0
	}
	return SessionSummary{
		SessionID:    s.id,
		LogFilePath:  s.filePath,
		StartedAt:    s.startedAt.Format(time.RFC3339),
		EndedAt:      now.Format(time.RFC3339),
		DurationMs:   dur,
		DeletedCount: s.deletedCount,
		SkippedCount: s.skippedCount,
		SystemCount:  s.systemCount,
		FreedBytes:   s.freedBytes,
		FreedHuman:   FormatBytes(s.freedBytes),
	}
}

// Close 写入会话汇总尾部、刷盘关闭文件句柄并返回最终统计结果（可安全重复调用）。
func (s *Session) Close() SessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	ended := time.Now()
	dur := ended.Sub(s.startedAt).Milliseconds()
	if dur < 0 {
		dur = 0
	}

	summary := SessionSummary{
		SessionID:    s.id,
		LogFilePath:  s.filePath,
		StartedAt:    s.startedAt.Format(time.RFC3339),
		EndedAt:      ended.Format(time.RFC3339),
		DurationMs:   dur,
		DeletedCount: s.deletedCount,
		SkippedCount: s.skippedCount,
		SystemCount:  s.systemCount,
		FreedBytes:   s.freedBytes,
		FreedHuman:   FormatBytes(s.freedBytes),
	}

	if !s.closed && s.file != nil {
		footer := fmt.Sprintf(
			"%s\n# SUMMARY | ended_at=%s | duration_ms=%d | deleted_count=%d | skipped_count=%d | system_count=%d | freed_bytes=%d | freed_human=%q\n",
			strings.Repeat("-", 96),
			summary.EndedAt,
			summary.DurationMs,
			summary.DeletedCount,
			summary.SkippedCount,
			summary.SystemCount,
			summary.FreedBytes,
			summary.FreedHuman,
		)
		_, _ = s.file.WriteString(footer)
		_ = s.file.Sync()
		_ = s.file.Close()
		s.file = nil
	}
	s.closed = true
	return summary
}

// FormatBytes 将字节数格式化为人类易读单位（B / KB / MB / GB / TB）。
func FormatBytes(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	const unit = 1024.0
	val := float64(b)
	for _, suffix := range []string{"KB", "MB", "GB", "TB"} {
		val /= unit
		if val < 1024.0 || suffix == "TB" {
			return fmt.Sprintf("%.2f %s", val, suffix)
		}
	}
	return fmt.Sprintf("%d B", b)
}

func createUniqueLogFile(logsDir string, now time.Time) (string, *os.File, error) {
	stem := "clean_" + now.Format("20060102_150405")
	for seq := 0; seq < 100; seq++ {
		name := stem + ".log"
		if seq > 0 {
			name = fmt.Sprintf("%s_%02d.log", stem, seq)
		}
		fullPath := filepath.Join(logsDir, name)
		f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return fullPath, f, nil
		}
		if !os.IsExist(err) {
			return "", nil, fmt.Errorf("logger: open log file %q failed: %w", fullPath, err)
		}
	}
	return "", nil, fmt.Errorf("logger: exhausted unique log filenames for %s", stem)
}

func sanitizeValue(val, fallback string) string {
	v := sanitizeSingleLine(strings.TrimSpace(val))
	if v == "" {
		return fallback
	}
	return v
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
