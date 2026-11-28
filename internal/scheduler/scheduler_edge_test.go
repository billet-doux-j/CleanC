//go:build windows

package scheduler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cleanc/internal/config"
	"cleanc/internal/procrun"
)

// TestHelperHungSchtasks 模拟极端情况下 schtasks.exe 及其子进程卡死挂起并占住输出管道。
func TestHelperHungSchtasks(t *testing.T) {
	role := os.Getenv("GO_WANT_SCHED_HUNG")
	if role == "" {
		return
	}
	grandPIDFile := os.Getenv("SCHED_HUNG_GRAND_PID")
	if role == "grand" {
		if grandPIDFile != "" {
			_ = os.WriteFile(grandPIDFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
		}
		fmt.Fprintln(os.Stdout, "SCHTASKS_GRANDCHILD_HANG")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if role == "child" {
		g := exec.Command(os.Args[0], "-test.run=^TestHelperHungSchtasks$")
		g.Env = append(os.Environ(), "GO_WANT_SCHED_HUNG=grand")
		g.Stdout = os.Stdout
		g.Stderr = os.Stderr
		_ = g.Start()
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

type realHungSchedRunner struct {
	real windowsHiddenRunner
}

func (r realHungSchedRunner) Run(ctx context.Context, _ string, _ ...string) (string, int, error) {
	return r.real.Run(ctx, os.Args[0], "-test.run=^TestHelperHungSchtasks$")
}

// TestSchedulerTimeoutAndCancelKillsProcessTreeAndNeverMaskErrors 验证 scheduler：
//  1. 当外部 schtasks 子进程树挂起超时或上游上下文取消时，立即强杀整个子孙进程树且不阻塞；
//  2. QueryStatusContext 在超时或取消时绝不会把 exitCode == -1 误判为“未注册（nil 错误）”。
func TestSchedulerTimeoutAndCancelKillsProcessTreeAndNeverMaskErrors(t *testing.T) {
	sandbox := t.TempDir()
	grandPIDFile := filepath.Join(sandbox, "sched_grand.pid")
	t.Setenv("GO_WANT_SCHED_HUNG", "child")
	t.Setenv("SCHED_HUNG_GRAND_PID", grandPIDFile)

	mgr, err := NewManager(
		WithExecutablePath(`D:\CleanC\CleanC.exe`),
		WithAdminCheck(func() bool { return true }),
		WithCommandTimeout(200*time.Millisecond),
		WithRunner(realHungSchedRunner{}),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. QueryStatus 超时：必须返回包装了 DeadlineExceeded 的错误，绝不能误返回 Registered=false, err=nil！
	started := time.Now()
	_, qErr := mgr.QueryStatus()
	if !errors.Is(qErr, context.DeadlineExceeded) {
		t.Fatalf("expected QueryStatus timeout to return context.DeadlineExceeded, got %v", qErr)
	}
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("QueryStatus hung for %v", elapsed)
	}

	rawPID, err := os.ReadFile(grandPIDFile)
	if err != nil {
		t.Fatalf("expected grandchild PID file: %v", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) && procrun.IsProcessAlive(pid) {
		time.Sleep(20 * time.Millisecond)
	}
	if procrun.IsProcessAlive(pid) {
		t.Fatalf("PROCESS LEAK: hung schtasks grandchild PID %d survived timeout", pid)
	}

	// 2. RegisterContext 上游取消：窗口退出取消 ctx 时立即返回 context.Canceled
	cancelMgr, _ := NewManager(
		WithExecutablePath(`D:\CleanC\CleanC.exe`),
		WithAdminCheck(func() bool { return true }),
		WithCommandTimeout(2*time.Minute),
		WithRunner(realHungSchedRunner{}),
	)
	parentCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(120 * time.Millisecond)
		cancel()
	}()

	regStarted := time.Now()
	regErr := cancelMgr.RegisterContext(parentCtx, config.AutoCleanSchedule{Enabled: true, Frequency: config.ScheduleWeekly})
	if !errors.Is(regErr, context.Canceled) {
		t.Fatalf("expected RegisterContext to return context.Canceled, got %v", regErr)
	}
	if elapsed := time.Since(regStarted); elapsed > 4*time.Second {
		t.Fatalf("RegisterContext blocked UI exit for %v", elapsed)
	}
}
