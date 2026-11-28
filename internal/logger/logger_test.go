package logger

import (
	"os"
	"strings"
	"sync"
	"testing"
)

func TestAuditLoggerConcurrentSessionAndListing(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	sess, err := mgr.StartSession(SessionOptions{
		Enabled:    true,
		Trigger:    "manual_ui",
		DeleteMode: "recycle_bin",
		Level:      "safe",
		IsAdmin:    true,
	})
	if err != nil {
		t.Fatalf("StartSession error: %v", err)
	}

	// 并发写入删除记录与占用跳过记录
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sess.RecordDeleted("user_temp", `C:\Users\Lenovo\AppData\Local\Temp\file.tmp`, 1024)
			sess.RecordSkipped("user_temp", `C:\Users\Lenovo\AppData\Local\Temp\locked.dat`, "sharing violation\nlocked by process")
		}(i)
	}
	wg.Wait()
	sess.RecordSystemAction("hiberfil_off", "powercfg -h off", 4*1024*1024*1024, nil)

	summary := sess.Close()
	if summary.DeletedCount != 10 || summary.SkippedCount != 10 || summary.SystemCount != 1 {
		t.Fatalf("unexpected counts in summary: %+v", summary)
	}
	wantBytes := int64(10*1024) + int64(4*1024*1024*1024)
	if summary.FreedBytes != wantBytes {
		t.Errorf("expected FreedBytes=%d, got %d", wantBytes, summary.FreedBytes)
	}
	if summary.LogFilePath == "" {
		t.Fatalf("expected non-empty LogFilePath when Enabled=true")
	}

	contentBytes, err := os.ReadFile(summary.LogFilePath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error: %v", summary.LogFilePath, err)
	}
	content := string(contentBytes)
	for _, token := range []string{
		"delete_mode=recycle_bin",
		"| DELETED |",
		"| SKIPPED |",
		"| SYS_OK |",
		"# SUMMARY |",
		"deleted_count=10",
		"skipped_count=10",
	} {
		if !strings.Contains(content, token) {
			t.Errorf("expected log file to contain %q, got:\n%s", token, content)
		}
	}

	logs, err := mgr.ListLogs()
	if err != nil {
		t.Fatalf("ListLogs error: %v", err)
	}
	if len(logs) != 1 || logs[0].Path != summary.LogFilePath {
		t.Errorf("unexpected ListLogs result: %+v", logs)
	}
}

func TestDisabledAuditSessionDoesNotTouchDisk(t *testing.T) {
	dir := t.TempDir()
	mgr, _ := NewManager(dir)

	sess, err := mgr.StartSession(SessionOptions{
		Enabled:    false,
		Trigger:    "scheduled_silent",
		DeleteMode: "permanent",
		Level:      "safe",
	})
	if err != nil {
		t.Fatalf("StartSession(disabled) error: %v", err)
	}
	sess.RecordDeleted("browser_cache", `C:\Temp\cache1`, 2048)
	summary := sess.Close()

	if summary.DeletedCount != 1 || summary.FreedBytes != 2048 {
		t.Errorf("expected in-memory summary to still work when file logging disabled: %+v", summary)
	}
	if summary.LogFilePath != "" {
		t.Errorf("expected empty LogFilePath when disabled, got %q", summary.LogFilePath)
	}
	if _, err := os.Stat(mgr.LogsDir()); !os.IsNotExist(err) {
		t.Errorf("expected logs/ directory NOT to be created when audit logging is disabled")
	}
}
