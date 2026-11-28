//go:build windows

package procrun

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
)

// TestHelperProcessTree 作为自举测试子进程/孙进程入口（仅当环境变量 GO_WANT_PROCRUN_HELPER 非空时激活），
// 真实复现 Dism.exe 派生 DismHost.exe 并共享标准输出/错误管道、长期挂起不退出的极端场景。
func TestHelperProcessTree(t *testing.T) {
	mode := os.Getenv("GO_WANT_PROCRUN_HELPER")
	if mode == "" {
		return
	}

	childPIDFile := os.Getenv("PROCRUN_CHILD_PID_FILE")
	grandPIDFile := os.Getenv("PROCRUN_GRAND_PID_FILE")

	if mode == "grandchild" {
		if grandPIDFile != "" {
			_ = os.WriteFile(grandPIDFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
		}
		fmt.Fprintln(os.Stdout, "GRANDCHILD_HOLDING_PIPE")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}

	if mode == "child" {
		if childPIDFile != "" {
			_ = os.WriteFile(childPIDFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
		}
		// 派生孙进程并刻意把当前 Stdout/Stderr 句柄继承给孙进程，制造传统 CommandContext 管道死锁条件
		grandCmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessTree$")
		grandCmd.Env = append(os.Environ(), "GO_WANT_PROCRUN_HELPER=grandchild")
		grandCmd.Stdout = os.Stdout
		grandCmd.Stderr = os.Stderr
		if err := grandCmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "spawn grandchild failed: %v\n", err)
			os.Exit(2)
		}
		fmt.Fprintln(os.Stdout, "CHILD_HOLDING_PIPE")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func TestRunHiddenProcessTreeKillsGrandchildrenAndReleasesPipesOnTimeout(t *testing.T) {
	sandbox := t.TempDir()
	childPIDPath := filepath.Join(sandbox, "child.pid")
	grandPIDPath := filepath.Join(sandbox, "grand.pid")

	t.Setenv("GO_WANT_PROCRUN_HELPER", "child")
	t.Setenv("PROCRUN_CHILD_PID_FILE", childPIDPath)
	t.Setenv("PROCRUN_GRAND_PID_FILE", grandPIDPath)

	ctx, cancel := context.WithTimeout(context.Background(), 220*time.Millisecond)
	defer cancel()

	started := time.Now()
	_, exitCode, err := RunHiddenProcessTree(ctx, os.Args[0], "-test.run=^TestHelperProcessTree$")
	elapsed := time.Since(started)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got err=%v (exitCode=%d)", err, exitCode)
	}
	// 若未正确强杀孙进程并释放继承管道，此处将被迫挂起整整 30 秒
	if elapsed > 4*time.Second {
		t.Fatalf("process-tree timeout blocked too long (%v); inherited pipe or grandchild leaked", elapsed)
	}

	childPID := readPIDFile(t, childPIDPath)
	grandPID := readPIDFile(t, grandPIDPath)

	waitProcessDead(t, childPID, "direct child")
	waitProcessDead(t, grandPID, "grandchild holding pipe")
}

func TestRunHiddenProcessTreeUserCancelImmediate(t *testing.T) {
	sandbox := t.TempDir()
	childPIDPath := filepath.Join(sandbox, "cancel_child.pid")
	grandPIDPath := filepath.Join(sandbox, "cancel_grand.pid")

	t.Setenv("GO_WANT_PROCRUN_HELPER", "child")
	t.Setenv("PROCRUN_CHILD_PID_FILE", childPIDPath)
	t.Setenv("PROCRUN_GRAND_PID_FILE", grandPIDPath)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 等待孙进程真实启动并写入 PID 后模拟用户点击“取消”或关闭窗口
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(grandPIDPath); err == nil && len(strings.TrimSpace(string(b))) > 0 {
				cancel()
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
	}()

	started := time.Now()
	_, _, err := RunHiddenProcessTree(ctx, os.Args[0], "-test.run=^TestHelperProcessTree$")
	elapsed := time.Since(started)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("user cancellation blocked for %v", elapsed)
	}

	childPID := readPIDFile(t, childPIDPath)
	grandPID := readPIDFile(t, grandPIDPath)
	waitProcessDead(t, childPID, "canceled child")
	waitProcessDead(t, grandPID, "canceled grandchild")
}

func TestDecodeConsoleBytesAndPreCanceledContext(t *testing.T) {
	if got := DecodeConsoleBytes(nil); got != "" {
		t.Errorf("expected empty string for nil bytes, got %q", got)
	}
	if got := DecodeConsoleBytes([]byte("DISM 组件存储清理")); got != "DISM 组件存储清理" {
		t.Errorf("unexpected UTF-8 decode: %q", got)
	}
	// 非 UTF-8 字节序列（GBK "成功" = 0xB3 0xC9 0xB9 0xA6）不应乱码崩溃
	rawANSI := []byte{0xB3, 0xC9, 0xB9, 0xA6}
	if got := DecodeConsoleBytes(rawANSI); got == "" {
		t.Errorf("expected non-empty decoded ANSI string")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, code, err := RunHiddenProcessTree(ctx, ResolveSystem32Binary("cmd.exe"), "/c", "echo", "never"); !errors.Is(err, context.Canceled) || code != -1 {
		t.Fatalf("expected immediate context.Canceled without spawning process, got code=%d err=%v", code, err)
	}
}

func readPIDFile(t *testing.T, p string) int {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("expected PID file %q to be written before kill: %v", p, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid PID %q in %s: %v", string(raw), p, err)
	}
	return pid
}

func waitProcessDead(t *testing.T, pid int, label string) {
	t.Helper()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !IsProcessAlive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("PROCESS LEAK: %s (PID=%d) is still alive after process-tree termination", label, pid)
}
