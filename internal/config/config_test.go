package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirstRunAndOnboardingLifecycle(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	// 1. 初始 config.json 不存在时，IsFirstRun 必须为 true，且不应偷偷落盘
	firstRun, err := mgr.IsFirstRun()
	if err != nil {
		t.Fatalf("IsFirstRun error: %v", err)
	}
	if !firstRun {
		t.Fatalf("expected IsFirstRun == true when config.json does not exist")
	}
	if mgr.Exists() {
		t.Fatalf("expected config.json NOT to be created on disk before user completes onboarding")
	}

	// 2. 校验默认配置项完全符合需求文档
	cfg, err := mgr.Load()
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if !cfg.FirstRun {
		t.Errorf("expected default FirstRun == true")
	}
	if !cfg.DeepClean.EnableWindowsUpdateCleanup || !cfg.DeepClean.EnableDISMCleanup || !cfg.DeepClean.EnableHibernationManager {
		t.Errorf("expected all 3 deep clean capability switches to default to true, got %+v", cfg.DeepClean)
	}
	if cfg.AutoClean.Enabled {
		t.Errorf("expected AutoClean.Enabled to default to false")
	}
	if cfg.AutoClean.Level != CleanLevelSafe {
		t.Errorf("expected AutoClean.Level == safe, got %q", cfg.AutoClean.Level)
	}
	if cfg.DeleteMode != DeleteModePermanent {
		t.Errorf("expected DeleteMode == permanent, got %q", cfg.DeleteMode)
	}
	if !cfg.EnableAuditLog {
		t.Errorf("expected EnableAuditLog == true by default")
	}

	// 3. 完成首次引导后，config.json 落盘且 FirstRun 变为 false
	cfg.DeleteMode = DeleteModeRecycleBin
	cfg.DeepClean.EnableHibernationManager = false
	saved, err := mgr.CompleteOnboarding(cfg)
	if err != nil {
		t.Fatalf("CompleteOnboarding error: %v", err)
	}
	if saved.FirstRun {
		t.Errorf("expected saved.FirstRun == false after CompleteOnboarding")
	}
	if !mgr.Exists() {
		t.Fatalf("expected config.json to exist after CompleteOnboarding")
	}

	// 4. 重新创建一个 Manager 实例读取验证持久化与首次运行标记
	mgr2, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager(2) error: %v", err)
	}
	firstRun2, err := mgr2.IsFirstRun()
	if err != nil {
		t.Fatalf("IsFirstRun(2) error: %v", err)
	}
	if firstRun2 {
		t.Errorf("expected IsFirstRun == false on subsequent launch")
	}
	reloaded, err := mgr2.Load()
	if err != nil {
		t.Fatalf("Load(2) error: %v", err)
	}
	if reloaded.DeleteMode != DeleteModeRecycleBin || reloaded.DeepClean.EnableHibernationManager {
		t.Errorf("unexpected reloaded config: %+v", reloaded)
	}
}

func TestConfigSanitizeEnforcesSafeAutoCleanLevel(t *testing.T) {
	dir := t.TempDir()
	mgr, _ := NewManager(dir)

	// 模拟篡改自动清理级别为 "deep"、非法周期与非法时间
	bad := DefaultConfig()
	bad.FirstRun = false
	bad.DeleteMode = "invalid_mode"
	bad.AutoClean.Enabled = true
	bad.AutoClean.Frequency = "hourly_hack"
	bad.AutoClean.Level = CleanLevel("deep")
	bad.AutoClean.DayOfWeek = "funday"
	bad.AutoClean.DayOfMonth = 31
	bad.AutoClean.StartTime = "99:88"

	saved, err := mgr.Save(bad)
	if err != nil {
		t.Fatalf("Save error: %v", err)
	}
	if saved.AutoClean.Level != CleanLevelSafe {
		t.Fatalf("SECURITY FAILURE: AutoClean.Level must be forced to %q, got %q", CleanLevelSafe, saved.AutoClean.Level)
	}
	if saved.AutoClean.Frequency != ScheduleWeekly {
		t.Errorf("expected invalid frequency to fallback to weekly, got %q", saved.AutoClean.Frequency)
	}
	if saved.DeleteMode != DeleteModePermanent {
		t.Errorf("expected invalid delete mode to fallback to permanent, got %q", saved.DeleteMode)
	}
	if saved.AutoClean.DayOfWeek != "SUN" || saved.AutoClean.DayOfMonth != 1 || saved.AutoClean.StartTime != "12:30" {
		t.Errorf("unexpected sanitized schedule fields: %+v", saved.AutoClean)
	}
}

func TestCorruptedConfigGracefulRecovery(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, ConfigFileName)
	if err := os.WriteFile(cfgFile, []byte("{corrupted json!!!"), 0o600); err != nil {
		t.Fatalf("write corrupted file: %v", err)
	}

	mgr, _ := NewManager(dir)
	recovered, err := mgr.Load()
	if err != nil {
		t.Fatalf("expected graceful fallback on corrupted JSON, got error: %v", err)
	}
	if !recovered.FirstRun {
		t.Errorf("expected recovered config to have FirstRun == true")
	}

	entries, _ := os.ReadDir(dir)
	foundBackup := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "config.json.corrupt.") {
			foundBackup = true
			break
		}
	}
	if !foundBackup {
		t.Errorf("expected corrupted config.json to be backed up as config.json.corrupt.*")
	}
}
