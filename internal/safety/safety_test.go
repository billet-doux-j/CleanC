//go:build windows

package safety

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDriveRootsBlocked(t *testing.T) {
	roots := []string{
		`C:\`,
		`c:/`,
		`D:\`,
		`\\?\C:\`,
		`\??\C:\`,
		`C:\Windows\..`,
		`C:\Users\Lenovo\..\..`,
	}

	for _, r := range roots {
		dec := InspectPath(r)
		if dec.Allowed {
			t.Errorf("expected drive root %q to be BLOCKED, but was ALLOWED (normalized=%q)", r, dec.NormalizedPath)
		}
		if dec.Rule != RuleDriveRoot {
			t.Errorf("expected rule %s for %q, got %s (%v)", RuleDriveRoot, r, dec.Rule, dec.Err)
		}
		if !errors.Is(dec.Err, ErrDriveRootProtected) {
			t.Errorf("expected ErrDriveRootProtected for %q, got %v", r, dec.Err)
		}
	}
}

func TestCoreSystemDirectoriesBlocked(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		wantRule RuleCode
		wantErr  error
	}{
		{"System32 self", `C:\Windows\System32`, RuleSystemCore, ErrSystemProtected},
		{"System32 child dll", `c:/windows/system32/kernel32.dll`, RuleSystemCore, ErrSystemProtected},
		{"System32 drivers etc", `C:\Windows\System32\drivers\etc\hosts`, RuleSystemCore, ErrSystemProtected},
		{"SysWOW64 child", `C:\Windows\SysWOW64\ntdll.dll`, RuleSystemCore, ErrSystemProtected},
		{"Windows Boot", `C:\Windows\Boot\EFI\bootmgfw.efi`, RuleSystemCore, ErrSystemProtected},
		{"Root EFI", `C:\EFI\Microsoft\Boot\BCD`, RuleSystemCore, ErrSystemProtected},
		{"WinSxS root", `C:\Windows\WinSxS`, RuleWinSxSDISMOnly, ErrWinSxSRequiresDISM},
		{"WinSxS child", `C:\Windows\WinSxS\Temp\PendingDeletes\foo.bin`, RuleWinSxSDISMOnly, ErrWinSxSRequiresDISM},
		{"Hiberfil powercfg only", `C:\hiberfil.sys`, RuleHiberfilPowercfgOnly, ErrHiberfilRequiresPowercfg},
		{"Pagefile", `C:\pagefile.sys`, RuleSystemCore, ErrSystemProtected},
		{"Bootmgr", `C:\bootmgr`, RuleSystemCore, ErrSystemProtected},
		{"System Volume Info", `C:\System Volume Information\SRM`, RuleSystemCore, ErrSystemProtected},
		{"Windows root ancestor", `C:\Windows`, RuleProtectedAncestor, ErrProtectedAncestor},
		{"Explorer.exe in Windows root", `C:\Windows\explorer.exe`, RuleSystemCore, ErrSystemProtected},
		{"Regedit.exe in Windows root", `C:\Windows\regedit.exe`, RuleSystemCore, ErrSystemProtected},
		{"Win.ini in Windows root", `C:\Windows\win.ini`, RuleSystemCore, ErrSystemProtected},
		{"Program Files root", `C:\Program Files`, RuleProgramFiles, ErrProgramFilesProtected},
		{"Program Files child", `C:\Program Files\Common Files\System\ado\msado15.dll`, RuleProgramFiles, ErrProgramFilesProtected},
		{"Program Files x86 root", `C:\Program Files (x86)`, RuleProgramFiles, ErrProgramFilesProtected},
		{"Program Files x86 child", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, RuleProgramFiles, ErrProgramFilesProtected},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := InspectPath(tc.path)
			if dec.Allowed {
				t.Fatalf("expected %q to be BLOCKED, got ALLOWED", tc.path)
			}
			if dec.Rule != tc.wantRule {
				t.Errorf("expected rule %s for %q, got %s", tc.wantRule, tc.path, dec.Rule)
			}
			if !errors.Is(dec.Err, tc.wantErr) {
				t.Errorf("expected error wrapping %v for %q, got %v", tc.wantErr, tc.path, dec.Err)
			}
		})
	}
}

func TestUserPersonalAndBrowserSensitiveDataBlocked(t *testing.T) {
	blockedPaths := []struct {
		name     string
		path     string
		wantRule RuleCode
	}{
		{"Users root", `C:\Users`, RuleProtectedAncestor},
		{"Any user profile root", `C:\Users\Alice`, RuleProtectedAncestor},
		{"User Documents root", `C:\Users\Alice\Documents`, RuleUserPersonalData},
		{"User Documents nested file", `C:\Users\Lenovo\Documents\Finance\2026_tax.xlsx`, RuleUserPersonalData},
		{"User Desktop file", `C:\Users\Lenovo\Desktop\project.docx`, RuleUserPersonalData},
		{"User Pictures", `C:\Users\Bob\Pictures\family.jpg`, RuleUserPersonalData},
		{"User Videos", `C:\Users\Bob\Videos\clip.mp4`, RuleUserPersonalData},
		{"User Music", `C:\Users\Bob\Music\song.flac`, RuleUserPersonalData},
		{"User SSH keys", `C:\Users\Lenovo\.ssh\id_ed25519`, RuleUserPersonalData},
		{"User OneDrive", `C:\Users\Lenovo\OneDrive\Documents\notes.md`, RuleUserPersonalData},
		{"User OneDrive Enterprise", `C:\Users\Lenovo\OneDrive - AcmeCorp\spec.pdf`, RuleUserPersonalData},
		{"NTUSER.DAT hive", `C:\Users\Lenovo\NTUSER.DAT`, RuleSystemCore},
		{"Downloads container root", `C:\Users\Lenovo\Downloads`, RuleProtectedContainerRoot},
		{"AppData container root", `C:\Users\Lenovo\AppData`, RuleProtectedContainerRoot},
		{"AppData Local container root", `C:\Users\Lenovo\AppData\Local`, RuleProtectedContainerRoot},
		{"User Temp container root", `C:\Users\Lenovo\AppData\Local\Temp`, RuleProtectedContainerRoot},
		{"Windows Temp container root", `C:\Windows\Temp`, RuleProtectedContainerRoot},
		{"Chrome Bookmarks", `C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\Default\Bookmarks`, RuleBrowserSensitiveData},
		{"Chrome Passwords", `C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\Default\Login Data`, RuleBrowserSensitiveData},
		{"Chrome Network Cookies", `C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies`, RuleBrowserSensitiveData},
		{"Chrome Profile 1 Cookies", `C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\Profile 1\Network\Cookies`, RuleBrowserSensitiveData},
		{"Edge Bookmarks", `C:\Users\Lenovo\AppData\Local\Microsoft\Edge\User Data\Default\Bookmarks`, RuleBrowserSensitiveData},
		{"Edge Login Data", `C:\Users\Lenovo\AppData\Local\Microsoft\Edge\User Data\Default\Login Data`, RuleBrowserSensitiveData},
		{"Firefox Bookmarks & History", `C:\Users\Lenovo\AppData\Roaming\Mozilla\Firefox\Profiles\abcd1234.default-release\places.sqlite`, RuleBrowserSensitiveData},
		{"Firefox Passwords JSON", `C:\Users\Lenovo\AppData\Roaming\Mozilla\Firefox\Profiles\abcd1234.default-release\logins.json`, RuleBrowserSensitiveData},
		{"Firefox Master Key DB", `C:\Users\Lenovo\AppData\Roaming\Mozilla\Firefox\Profiles\abcd1234.default-release\key4.db`, RuleBrowserSensitiveData},
		{"Firefox Cookies SQLite", `C:\Users\Lenovo\AppData\Roaming\Mozilla\Firefox\Profiles\abcd1234.default-release\cookies.sqlite`, RuleBrowserSensitiveData},
	}

	for _, tc := range blockedPaths {
		t.Run(tc.name, func(t *testing.T) {
			dec := InspectPath(tc.path)
			if dec.Allowed {
				t.Fatalf("expected %q to be BLOCKED, got ALLOWED", tc.path)
			}
			if dec.Rule != tc.wantRule {
				t.Errorf("expected rule %s for %q, got %s (%s)", tc.wantRule, tc.path, dec.Rule, dec.Reason)
			}
		})
	}
}

func TestWin32BypassTricksBlocked(t *testing.T) {
	bypasses := []string{
		"",
		"   ",
		`relative\path\file.tmp`,
		`C:Windows\Temp\drive_relative.tmp`,
		`\\127.0.0.1\c$\Windows\Temp\unc.tmp`,
		`\\?\UNC\server\share\file.tmp`,
		`\\.\PhysicalDrive0`,
		`C:\Temp\normal.txt:ads_hidden_stream`,
		"C:\\Temp\\bad\x00null.tmp",
		`C:\Temp\CON`,
		`C:\Temp\NUL.txt`,
		// 路径穿越至 System32 / Documents
		`C:\Windows\Temp\..\System32\cmd.exe`,
		`C:\Users\Lenovo\AppData\Local\Temp\..\..\..\Documents\secret.pdf`,
		// Win32 尾随句点与尾随空格绕过
		`C:\Windows\System32.\cmd.exe`,
		`C:\Windows\System32 \cmd.exe`,
		`C:\Users\Lenovo\Desktop...\important.txt`,
		// 8.3 短文件名绕过（本机 C:\PROGRA~1 指向 C:\Program Files）
		`C:\PROGRA~1\test_nonexistent_app\app.exe`,
	}

	for _, p := range bypasses {
		if err := ValidateDeleteTarget(p); err == nil {
			t.Errorf("expected bypass vector %q to be BLOCKED, but ValidateDeleteTarget returned nil", p)
		}
	}
}

func TestEligibleCleanupPathsAllowed(t *testing.T) {
	allowed := []string{
		`C:\Windows\Temp\cab_1234_5`,
		`C:\Windows\Temp\nested\old_installer.log`,
		`C:\Users\Lenovo\AppData\Local\Temp\chrome_installer.tmp`,
		`C:\Windows\SoftwareDistribution\Download\9a8b7c6d\windows11-kb500.cab`,
		`C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_00012a`,
		`C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\Default\Code Cache\js\index`,
		`C:\Users\Lenovo\AppData\Local\Microsoft\Edge\User Data\Default\Cache\Cache_Data\data_1`,
		`C:\Users\Lenovo\AppData\Local\Mozilla\Firefox\Profiles\abcd1234.default-release\cache2\entries\A1B2C3`,
		`C:\Users\Lenovo\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db`,
		`C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_foo\Report.wer`,
		`C:\Users\Lenovo\Downloads\ubuntu-24.04-desktop-amd64.iso`,
	}

	for _, p := range allowed {
		dec := InspectPath(p)
		if !dec.Allowed {
			t.Errorf("expected safe cleanup candidate %q to be ALLOWED, but was BLOCKED by %s: %s", p, dec.Rule, dec.Reason)
		}
	}
}

func TestJunctionReparsePointAntiPenetration(t *testing.T) {
	tempRoot := t.TempDir()
	protectedVault := filepath.Join(tempRoot, "ProtectedVault")
	if err := os.MkdirAll(protectedVault, 0o755); err != nil {
		t.Fatalf("mkdir protectedVault: %v", err)
	}
	secretFile := filepath.Join(protectedVault, "important.key")
	if err := os.WriteFile(secretFile, []byte("keep-safe"), 0o600); err != nil {
		t.Fatalf("write secretFile: %v", err)
	}

	// 使用自定义 Guard 将 protectedVault 注册为受保护目录树
	guard := NewGuard(WithExtraProtectedSubtree(protectedVault, "UnitTestProtectedVault"))

	// 在 tempRoot 下创建指向 protectedVault 的 NTFS Junction（无需管理员权限即可执行 mklink /J）
	junctionDir := filepath.Join(tempRoot, "innocent_cache_link")
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionDir, protectedVault)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable in current test environment: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	defer os.Remove(junctionDir) // os.Remove 仅移除空联接点本身，不触碰目标内容

	// 1. 验证 IsReparsePoint 能准确识别 NTFS Junction
	isRP, err := IsReparsePoint(junctionDir)
	if err != nil {
		t.Fatalf("IsReparsePoint(%q) error: %v", junctionDir, err)
	}
	if !isRP {
		t.Errorf("expected IsReparsePoint(%q) == true for NTFS junction, got false", junctionDir)
	}

	// 普通目录不应被误判为重解析点
	isNormalRP, err := IsReparsePoint(protectedVault)
	if err != nil {
		t.Fatalf("IsReparsePoint(%q) error: %v", protectedVault, err)
	}
	if isNormalRP {
		t.Errorf("expected IsReparsePoint(%q) == false for normal directory, got true", protectedVault)
	}

	// 2. 验证通过 Junction 穿透删除受保护目录自身、内部已存在文件及内部不存在子路径均会被 Guard 拦截！
	for _, target := range []string{
		junctionDir,
		filepath.Join(junctionDir, "important.key"),
		filepath.Join(junctionDir, "nonexistent_sub", "future.key"),
	} {
		dec := guard.Inspect(target)
		if dec.Allowed {
			t.Fatalf("SECURITY FAILURE: expected path through NTFS junction %q -> %q to be BLOCKED, but got ALLOWED", target, dec.ResolvedPath)
		}
	}
}

func TestCheckPrivilegeSmoke(t *testing.T) {
	status := CheckPrivilege()
	wantAdmin := status.IsElevated || status.IsAdminGroup
	if status.IsAdmin != wantAdmin {
		t.Errorf("PrivilegeStatus inconsistent: %+v", status)
	}
	if IsAdmin() != status.IsAdmin {
		t.Errorf("IsAdmin() != CheckPrivilege().IsAdmin")
	}
}
