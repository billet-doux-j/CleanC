//go:build windows

package scheduler

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"cleanc/internal/config"
)

type recordedCall struct {
	name string
	args []string
}

type mockRunner struct {
	calls  []recordedCall
	queued []struct {
		out      string
		exitCode int
		err      error
	}
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) (string, int, error) {
	cp := append([]string(nil), args...)
	m.calls = append(m.calls, recordedCall{name: name, args: cp})
	if len(m.queued) == 0 {
		return "", 0, nil
	}
	head := m.queued[0]
	m.queued = m.queued[1:]
	return head.out, head.exitCode, head.err
}

func TestRegisterWeeklyAndMonthlyArguments(t *testing.T) {
	runner := &mockRunner{}
	mgr, err := NewManager(
		WithExecutablePath(`D:\CleanC\CleanC.exe`),
		WithRunner(runner),
		WithAdminCheck(func() bool { return true }),
	)
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	// 1. 每周任务：验证绝不包含 ONLOGON/ONSTART，且强制携带 --silent-safe-clean 与 /RL HIGHEST /F
	err = mgr.Register(config.AutoCleanSchedule{
		Enabled:   true,
		Frequency: config.ScheduleWeekly,
		Level:     config.CleanLevel("deep"), // 即使传入异常值也只允许注册安全清理参数
		DayOfWeek: "fri",
		StartTime: "18:00",
	})
	if err != nil {
		t.Fatalf("Register weekly error: %v", err)
	}

	wantWeekly := []string{
		"/Create",
		"/TN", DefaultTaskName,
		"/TR", `"D:\CleanC\CleanC.exe" --silent-safe-clean`,
		"/SC", "WEEKLY",
		"/D", "FRI",
		"/ST", "18:00",
		"/RL", "HIGHEST",
		"/F",
	}
	if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0].args, wantWeekly) {
		t.Fatalf("unexpected weekly schtasks args:\ngot:  %#v\nwant: %#v", runner.calls[0].args, wantWeekly)
	}

	// 2. 每月任务
	runner.calls = nil
	err = mgr.Register(config.AutoCleanSchedule{
		Enabled:    true,
		Frequency:  config.ScheduleMonthly,
		DayOfMonth: 15,
		StartTime:  "12:30",
	})
	if err != nil {
		t.Fatalf("Register monthly error: %v", err)
	}

	wantMonthly := []string{
		"/Create",
		"/TN", DefaultTaskName,
		"/TR", `"D:\CleanC\CleanC.exe" --silent-safe-clean`,
		"/SC", "MONTHLY",
		"/D", "15",
		"/ST", "12:30",
		"/RL", "HIGHEST",
		"/F",
	}
	if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0].args, wantMonthly) {
		t.Fatalf("unexpected monthly schtasks args:\ngot:  %#v\nwant: %#v", runner.calls[0].args, wantMonthly)
	}
}

func TestRegisterRequiresAdminPrivilege(t *testing.T) {
	runner := &mockRunner{}
	mgr, err := NewManager(
		WithExecutablePath(`D:\CleanC\CleanC.exe`),
		WithRunner(runner),
		WithAdminCheck(func() bool { return false }),
	)
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	err = mgr.Register(config.AutoCleanSchedule{Enabled: true, Frequency: config.ScheduleWeekly})
	if !errors.Is(err, ErrAdminRequired) {
		t.Fatalf("expected ErrAdminRequired when non-admin, got %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected schtasks NOT to be invoked when non-admin")
	}
}

func TestQueryAndIdempotentUnregister(t *testing.T) {
	runner := &mockRunner{
		queued: []struct {
			out      string
			exitCode int
			err      error
		}{
			// 第一次 Query：已注册
			{out: `"\CleanC_AutoSafeClean","2026/12/06 12:30:00","Ready"`, exitCode: 0, err: nil},
			// Delete 成功
			{out: `SUCCESS: The scheduled task "CleanC_AutoSafeClean" was successfully deleted.`, exitCode: 0, err: nil},
			// 第二次 Unregister 先调用 Query：返回不存在（exitCode 1）
			{out: `错误: 系统找不到指定的文件。`, exitCode: 1, err: errors.New("exit status 1")},
		},
	}

	mgr, _ := NewManager(
		WithExecutablePath(`D:\CleanC\CleanC.exe`),
		WithRunner(runner),
		WithAdminCheck(func() bool { return true }),
	)

	// 首次卸载：先 Query 发现存在，再调用 /Delete
	if err := mgr.Unregister(); err != nil {
		t.Fatalf("first Unregister failed: %v", err)
	}
	// 再次卸载（幂等）：Query 发现已不存在，直接返回 nil 且不再重复调用 /Delete
	if err := mgr.Unregister(); err != nil {
		t.Fatalf("idempotent Unregister failed: %v", err)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("expected 3 schtasks calls (Query -> Delete -> Query), got %d", len(runner.calls))
	}
}

func TestRealSystemQueryNonExistentTaskSmoke(t *testing.T) {
	// 在真实 Windows 系统上只读调用 schtasks /Query 查询一个不存在的隔离任务名，验证无黑框、无乱码、返回 Registered=false
	mgr, err := NewManager(
		WithTaskName("CleanC_UnitTest_NeverRegistered_9981"),
		WithExecutablePath(`D:\CleanC\CleanC.exe`),
	)
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}
	st, err := mgr.QueryStatus()
	if err != nil {
		t.Fatalf("real schtasks QueryStatus error: %v", err)
	}
	if st.Registered {
		t.Errorf("expected non-existent task Registered == false, got %+v", st)
	}
	if !strings.Contains(st.TaskName, "CleanC_UnitTest_NeverRegistered_9981") {
		t.Errorf("unexpected TaskName: %q", st.TaskName)
	}
}
