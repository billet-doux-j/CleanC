//go:build windows

package safety

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	// ErrDriveRootProtected 禁止删除任何磁盘驱动器根目录（如 C:\、D:\）。
	ErrDriveRootProtected = errors.New("safety: drive root directory is strictly protected")
	// ErrSystemProtected 禁止删除或修改核心 Windows 系统目录及关键引导/内核文件。
	ErrSystemProtected = errors.New("safety: core Windows system path is strictly protected")
	// ErrWinSxSRequiresDISM 禁止直接删除 WinSxS 文件，仅允许通过官方 DISM 命令执行组件清理。
	ErrWinSxSRequiresDISM = errors.New("safety: C:\\Windows\\WinSxS cannot be deleted directly; use official DISM cleanup only")
	// ErrHiberfilRequiresPowercfg 禁止直接删除休眠文件，仅允许通过 powercfg -h off/on 管理。
	ErrHiberfilRequiresPowercfg = errors.New("safety: hiberfil.sys cannot be deleted directly; use powercfg -h off/on only")
	// ErrProgramFilesProtected 禁止删除 Program Files / Program Files (x86) 及其子目录。
	ErrProgramFilesProtected = errors.New("safety: Program Files directory is strictly protected")
	// ErrUserPersonalDataProtected 禁止删除用户个人文档、桌面、图片、视频、音乐与 OneDrive 等目录。
	ErrUserPersonalDataProtected = errors.New("safety: user personal data directory is strictly protected")
	// ErrBrowserUserDataProtected 禁止触碰浏览器书签、密码库、Cookie 与历史记录等核心用户数据。
	ErrBrowserUserDataProtected = errors.New("safety: browser bookmarks, passwords, cookies, and profile databases are strictly protected")
	// ErrProtectedAncestor 禁止整体删除包含受保护子目录的上级父目录（如 C:\Windows、C:\Users、C:\Users\<User>）。
	ErrProtectedAncestor = errors.New("safety: cannot delete ancestor directory containing protected system or user paths")
	// ErrProtectedContainerRoot 禁止删除系统容器目录本身（如 Temp、Downloads、AppData 根目录），仅允许清理其内部可安全移除的子项。
	ErrProtectedContainerRoot = errors.New("safety: container root directory itself cannot be deleted; only eligible inner items may be cleaned")
	// ErrSelfProtected 禁止删除 CleanC 自身程序文件或配置文件。
	ErrSelfProtected = errors.New("safety: CleanC application files are protected from self-deletion")
	// ErrReparseLoopOrUnresolvable 表示路径包含自指循环联接（Directory Loop Junction）或无法安全解析的重解析点目标。
	ErrReparseLoopOrUnresolvable = errors.New("safety: circular reparse point loop or unresolvable link target")
)

// RuleCode 标识触发白名单拦截或放行的具体规则分类。
type RuleCode string

const (
	RuleAllowed                RuleCode = "ALLOWED"
	RuleInvalidPath            RuleCode = "INVALID_PATH"
	RuleDriveRoot              RuleCode = "DRIVE_ROOT"
	RuleSystemCore             RuleCode = "SYSTEM_CORE"
	RuleWinSxSDISMOnly         RuleCode = "WINSXS_DISM_ONLY"
	RuleHiberfilPowercfgOnly   RuleCode = "HIBERFIL_POWERCFG_ONLY"
	RuleProgramFiles           RuleCode = "PROGRAM_FILES"
	RuleUserPersonalData       RuleCode = "USER_PERSONAL_DATA"
	RuleBrowserSensitiveData   RuleCode = "BROWSER_SENSITIVE_DATA"
	RuleProtectedAncestor      RuleCode = "PROTECTED_ANCESTOR"
	RuleProtectedContainerRoot RuleCode = "PROTECTED_CONTAINER_ROOT"
	RuleSelfProtected          RuleCode = "SELF_PROTECTED"
	RuleReparseLoop            RuleCode = "REPARSE_LOOP_OR_UNRESOLVABLE"
)

// Decision 表示路径白名单拦截器的完整判定结果，可供后端删除模块拦截与前端展示解释共用。
type Decision struct {
	Allowed        bool     `json:"allowed"`
	NormalizedPath string   `json:"normalizedPath"`
	ResolvedPath   string   `json:"resolvedPath"`
	Rule           RuleCode `json:"rule"`
	Reason         string   `json:"reason"`
	Err            error    `json:"-"`
}

type protectedSubtree struct {
	prefix string // 已规范化且全小写的目录路径（不含末尾反斜杠）
	rule   RuleCode
	err    error
	label  string
}

type protectedExact struct {
	path  string // 已规范化且全小写的精确文件或容器目录路径
	rule  RuleCode
	err   error
	label string
}

// Guard 是内置硬编码系统与个人目录白名单的路径安全校验器，并发安全。
type Guard struct {
	subtrees        []protectedSubtree
	exacts          map[string]protectedExact
	windowsRoots    []string // 小写形式，如 `c:\windows`
	usersRoots      []string // 小写形式，如 `c:\users`
	selfProtected   map[string]struct{}
	extraSubtreesMu sync.RWMutex
	extraSubtrees   []protectedSubtree
}

// Option 用于定制 Guard（主要用于测试注入额外保护目录或自定义环境根路径）。
type Option func(*Guard)

// WithExtraProtectedSubtree 追加自定义受保护目录树（其自身、所有子项及直接上级祖先均不可整体删除）。
func WithExtraProtectedSubtree(dirPath string, label string) Option {
	return func(g *Guard) {
		if norm, err := NormalizeWindowsPath(dirPath); err == nil && !isDriveRoot(norm) {
			g.extraSubtrees = append(g.extraSubtrees, protectedSubtree{
				prefix: strings.ToLower(strings.TrimRight(norm, `\`)),
				rule:   RuleSystemCore,
				err:    ErrSystemProtected,
				label:  label,
			})
		}
	}
}

var (
	defaultGuardOnce sync.Once
	defaultGuardInst *Guard
)

// DefaultGuard 返回全局默认的硬编码路径安全校验器单例。
func DefaultGuard() *Guard {
	defaultGuardOnce.Do(func() {
		defaultGuardInst = NewGuard()
	})
	return defaultGuardInst
}

// ValidateDeleteTarget 使用默认白名单校验器判断目标路径是否允许执行删除或修改；若受保护则返回带分类的错误。
func ValidateDeleteTarget(targetPath string) error {
	return DefaultGuard().ValidateDeleteTarget(targetPath)
}

// IsProtectedPath 使用默认白名单校验器判断目标路径是否受保护（包括非法路径）。
func IsProtectedPath(targetPath string) bool {
	return !DefaultGuard().Inspect(targetPath).Allowed
}

// InspectPath 使用默认白名单校验器返回结构化的判定详情。
func InspectPath(targetPath string) Decision {
	return DefaultGuard().Inspect(targetPath)
}

// NewGuard 构建内置核心系统目录、Program Files、个人文档目录与浏览器隐私保护规则的 Guard。
func NewGuard(opts ...Option) *Guard {
	g := &Guard{
		exacts:        make(map[string]protectedExact),
		selfProtected: make(map[string]struct{}),
	}

	// 收集需要保护的系统盘与环境变量对应的 Windows / Program Files / Users 根目录（同时硬编码兜底 C:\）
	winRoots := collectUniqueNormalizedDirs([]string{
		`C:\Windows`,
		os.Getenv("SystemRoot"),
		os.Getenv("windir"),
	})
	g.windowsRoots = toLowerTrimmedSlice(winRoots)

	progFilesRoots := collectUniqueNormalizedDirs([]string{
		`C:\Program Files`,
		`C:\Program Files (x86)`,
		os.Getenv("ProgramFiles"),
		os.Getenv("ProgramFiles(x86)"),
		os.Getenv("ProgramW6432"),
	})

	usersRoots := collectUniqueNormalizedDirs([]string{
		`C:\Users`,
		filepath.Dir(strings.TrimSpace(os.Getenv("USERPROFILE"))),
	})
	g.usersRoots = toLowerTrimmedSlice(usersRoots)

	// 1. Windows 核心子目录（严禁删除自身、任何子项或整体删除其上级父目录）
	for _, wr := range winRoots {
		g.addExact(wr, RuleProtectedAncestor, ErrProtectedAncestor, "Windows root directory")
		// 容器目录：允许清理 C:\Windows\Temp\* 内部文件，但禁止删除 C:\Windows\Temp 目录自身
		g.addExact(filepath.Join(wr, "Temp"), RuleProtectedContainerRoot, ErrProtectedContainerRoot, "Windows Temp root container")

		// WinSxS 单独标记：仅允许官方 DISM 命令清理
		g.addSubtree(filepath.Join(wr, "WinSxS"), RuleWinSxSDISMOnly, ErrWinSxSRequiresDISM, "WinSxS component store (DISM only)")

		coreWinSubdirs := []string{
			"System32",
			"SysWOW64",
			"SysArm32",
			"Sysnative",
			"Boot",
			"Fonts",
			"servicing",
			"SystemApps",
			"SystemResources",
			"Microsoft.NET",
			"Resources",
			"PolicyDefinitions",
			"Branding",
			"security",
			"CSC",
		}
		for _, sub := range coreWinSubdirs {
			g.addSubtree(filepath.Join(wr, sub), RuleSystemCore, ErrSystemProtected, `Windows\`+sub)
		}
	}

	// 2. 系统引导、恢复分区目录与特殊内核系统文件（同时覆盖 C:\ 与当前 SystemDrive）
	sysDrives := collectUniqueSystemDrives()
	for _, drv := range sysDrives {
		g.addSubtree(drv+`Boot`, RuleSystemCore, ErrSystemProtected, "System Boot directory")
		g.addSubtree(drv+`EFI`, RuleSystemCore, ErrSystemProtected, "EFI System directory")
		g.addSubtree(drv+`Recovery`, RuleSystemCore, ErrSystemProtected, "Windows Recovery directory")
		g.addSubtree(drv+`System Volume Information`, RuleSystemCore, ErrSystemProtected, "System Volume Information")
		g.addSubtree(drv+`ProgramData\Microsoft\Windows\Start Menu`, RuleSystemCore, ErrSystemProtected, "System Start Menu")

		g.addExact(drv+`ProgramData`, RuleProtectedAncestor, ErrProtectedAncestor, "ProgramData root directory")
		g.addExact(drv+`bootmgr`, RuleSystemCore, ErrSystemProtected, "Windows Boot Manager (bootmgr)")
		g.addExact(drv+`BOOTNXT`, RuleSystemCore, ErrSystemProtected, "Windows Boot Next (BOOTNXT)")
		g.addExact(drv+`pagefile.sys`, RuleSystemCore, ErrSystemProtected, "Virtual memory pagefile.sys")
		g.addExact(drv+`swapfile.sys`, RuleSystemCore, ErrSystemProtected, "UWP swapfile.sys")
		// hiberfil.sys 仅允许通过 powercfg -h off/on 开关释放，严禁直接文件删除
		g.addExact(drv+`hiberfil.sys`, RuleHiberfilPowercfgOnly, ErrHiberfilRequiresPowercfg, "Hibernation file (powercfg only)")
	}

	// 3. Program Files 与 Program Files (x86) 硬编码保护
	for _, pf := range progFilesRoots {
		g.addSubtree(pf, RuleProgramFiles, ErrProgramFilesProtected, pf)
	}

	// 4. 用户根目录容器与当前环境变量指向的个人文件夹（如用户在系统属性中迁移过个人目录位置亦可保护）
	for _, ur := range usersRoots {
		g.addExact(ur, RuleProtectedAncestor, ErrProtectedAncestor, "Users root directory")
	}
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		g.registerUserProfileRules(up)
	}
	for _, oneDriveEnv := range []string{"OneDrive", "OneDriveConsumer", "OneDriveCommercial"} {
		if od := strings.TrimSpace(os.Getenv(oneDriveEnv)); od != "" {
			g.addSubtree(od, RuleUserPersonalData, ErrUserPersonalDataProtected, "OneDrive personal directory")
		}
	}

	// 5. 保护 CleanC 自身可执行文件与同级 config.json
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		if normExe, nErr := NormalizeWindowsPath(exePath); nErr == nil {
			g.selfProtected[strings.ToLower(normExe)] = struct{}{}
			cfgPath := filepath.Join(filepath.Dir(normExe), "config.json")
			g.selfProtected[strings.ToLower(cfgPath)] = struct{}{}
		}
	}

	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}

	return g
}

// ValidateDeleteTarget 判断目标路径是否允许删除或修改；若命中白名单或语法非法，返回错误。
func (g *Guard) ValidateDeleteTarget(targetPath string) error {
	dec := g.Inspect(targetPath)
	if !dec.Allowed {
		return dec.Err
	}
	return nil
}

// IsProtectedPath 返回目标路径是否受白名单保护（或非法不可操作）。
func (g *Guard) IsProtectedPath(targetPath string) bool {
	return !g.Inspect(targetPath).Allowed
}

// Inspect 对输入路径执行“规范化路径 + 符号链接/联接解析后真实路径”双重白名单拦截判定。
func (g *Guard) Inspect(targetPath string) Decision {
	norm, err := NormalizeWindowsPath(targetPath)
	if err != nil {
		return Decision{
			Allowed: false,
			Rule:    RuleInvalidPath,
			Reason:  err.Error(),
			Err:     err,
		}
	}

	resolved, resErr := ResolveTargetPathStrict(norm)
	if resErr != nil {
		return Decision{
			Allowed:        false,
			NormalizedPath: norm,
			Rule:           RuleReparseLoop,
			Reason:         resErr.Error(),
			Err:            resErr,
		}
	}

	// 先检查字面规范化路径，再检查解析重解析点（Symlink/Junction）后的真实目标路径；任一命中保护即刻拦截。
	if blocked, dec := g.checkSingleCandidate(norm, norm, resolved); blocked {
		return dec
	}
	if !strings.EqualFold(norm, resolved) {
		if blocked, dec := g.checkSingleCandidate(resolved, norm, resolved); blocked {
			return dec
		}
	}

	return Decision{
		Allowed:        true,
		NormalizedPath: norm,
		ResolvedPath:   resolved,
		Rule:           RuleAllowed,
		Reason:         "eligible path outside protected system and personal directories",
	}
}

func (g *Guard) checkSingleCandidate(candidate, norm, resolved string) (bool, Decision) {
	// 1. 盘符根目录硬性拦截（A:\ .. Z:\）
	if isDriveRoot(candidate) {
		err := fmt.Errorf("%w: %s", ErrDriveRootProtected, candidate)
		return true, Decision{
			Allowed:        false,
			NormalizedPath: norm,
			ResolvedPath:   resolved,
			Rule:           RuleDriveRoot,
			Reason:         err.Error(),
			Err:            err,
		}
	}

	lower := strings.ToLower(strings.TrimRight(candidate, `\`))

	// 2. CleanC 自身程序与配置防误删
	if _, ok := g.selfProtected[lower]; ok {
		err := fmt.Errorf("%w: %s", ErrSelfProtected, candidate)
		return true, Decision{
			Allowed:        false,
			NormalizedPath: norm,
			ResolvedPath:   resolved,
			Rule:           RuleSelfProtected,
			Reason:         err.Error(),
			Err:            err,
		}
	}

	// 3. 精确路径拦截（含容器根目录本身、hiberfil.sys、bootmgr、C:\Windows、C:\Users 等）
	if exact, ok := g.exacts[lower]; ok {
		err := fmt.Errorf("%w (%s): %s", exact.err, exact.label, candidate)
		return true, Decision{
			Allowed:        false,
			NormalizedPath: norm,
			ResolvedPath:   resolved,
			Rule:           exact.rule,
			Reason:         err.Error(),
			Err:            err,
		}
	}

	// 4. 硬编码受保护子树（自身、所有子孙路径，以及任何包含受保护子树的上级祖先目录均严禁删除）
	for _, st := range g.subtrees {
		if isSameOrDescendant(lower, st.prefix) {
			err := fmt.Errorf("%w (%s): %s", st.err, st.label, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           st.rule,
				Reason:         err.Error(),
				Err:            err,
			}
		}
		if isStrictAncestor(lower, st.prefix) {
			err := fmt.Errorf("%w (contains %s): %s", ErrProtectedAncestor, st.label, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleProtectedAncestor,
				Reason:         err.Error(),
				Err:            err,
			}
		}
	}

	// 检查通过 Option 动态注入的附加保护子树
	g.extraSubtreesMu.RLock()
	extra := g.extraSubtrees
	g.extraSubtreesMu.RUnlock()
	for _, st := range extra {
		if isSameOrDescendant(lower, st.prefix) {
			err := fmt.Errorf("%w (%s): %s", st.err, st.label, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           st.rule,
				Reason:         err.Error(),
				Err:            err,
			}
		}
		if isStrictAncestor(lower, st.prefix) {
			err := fmt.Errorf("%w (contains %s): %s", ErrProtectedAncestor, st.label, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleProtectedAncestor,
				Reason:         err.Error(),
				Err:            err,
			}
		}
	}

	// 5. C:\Windows 直属关键系统二进制/配置文件保护（如 explorer.exe、regedit.exe、win.ini 等）
	if blocked, dec := g.checkDirectWindowsRootFiles(lower, candidate, norm, resolved); blocked {
		return true, dec
	}

	// 6. C:\Users\<AnyUser>\... 通配所有本机用户账户的个人文档目录、注册表配置单元与浏览器核心隐私数据
	if blocked, dec := g.checkAnyUserProfileRules(lower, candidate, norm, resolved); blocked {
		return true, dec
	}

	return false, Decision{}
}

// checkDirectWindowsRootFiles 保护直接位于 C:\Windows 根下的可执行程序、驱动与核心系统配置（允许清理符合规则的 .log / .tmp）。
func (g *Guard) checkDirectWindowsRootFiles(lower, candidate, norm, resolved string) (bool, Decision) {
	parent := filepath.Dir(lower)
	for _, wr := range g.windowsRoots {
		if parent == wr {
			ext := strings.ToLower(filepath.Ext(lower))
			switch ext {
			case ".exe", ".dll", ".sys", ".ini", ".dat", ".bfsvc", ".nls", ".mun", ".cat", ".mum", ".mib":
				err := fmt.Errorf("%w (core file in Windows root): %s", ErrSystemProtected, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleSystemCore,
					Reason:         err.Error(),
					Err:            err,
				}
			}
		}
	}
	return false, Decision{}
}

// userProtectedPersonalFolders 为任意 C:\Users\<User>\ 下严禁触碰的个人资料子目录树（小写匹配）。
var userProtectedPersonalFolders = map[string]string{
	"documents":    "User Documents",
	"my documents": "User My Documents",
	"desktop":      "User Desktop",
	"pictures":     "User Pictures",
	"my pictures":  "User My Pictures",
	"videos":       "User Videos",
	"my videos":    "User My Videos",
	"music":        "User Music",
	"my music":     "User My Music",
	"favorites":    "User Favorites",
	"contacts":     "User Contacts",
	"links":        "User Links",
	"saved games":  "User Saved Games",
	"searches":     "User Searches",
	".ssh":         "User SSH Keys",
	".gnupg":       "User GPG Keys",
}

// checkAnyUserProfileRules 针对 C:\Users\<AnyUser>\... 实施模式级拦截，无需枚举磁盘即可保护本机所有用户的个人文档与浏览器隐私文件。
func (g *Guard) checkAnyUserProfileRules(lower, candidate, norm, resolved string) (bool, Decision) {
	for _, ur := range g.usersRoots {
		prefix := ur + `\`
		if !strings.HasPrefix(lower, prefix) {
			continue
		}
		rel := lower[len(prefix):] // 形如 `<user>` 或 `<user>\documents\report.docx`
		parts := strings.Split(rel, `\`)
		if len(parts) == 0 || parts[0] == "" {
			continue
		}

		// 6.1 禁止整体删除 `C:\Users\<User>` 用户主目录本身
		if len(parts) == 1 {
			err := fmt.Errorf("%w (user profile root): %s", ErrProtectedAncestor, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleProtectedAncestor,
				Reason:         err.Error(),
				Err:            err,
			}
		}

		second := parts[1]

		// 6.2 保护用户注册表配置单元 NTUSER.DAT*
		if len(parts) == 2 && strings.HasPrefix(second, "ntuser.dat") {
			err := fmt.Errorf("%w (user registry hive): %s", ErrSystemProtected, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleSystemCore,
				Reason:         err.Error(),
				Err:            err,
			}
		}

		// 6.3 保护所有个人数据目录（Documents、Desktop、Pictures、Videos、Music、.ssh 等）及 OneDrive* 同步目录
		if label, ok := userProtectedPersonalFolders[second]; ok {
			err := fmt.Errorf("%w (%s): %s", ErrUserPersonalDataProtected, label, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleUserPersonalData,
				Reason:         err.Error(),
				Err:            err,
			}
		}
		if second == "onedrive" || strings.HasPrefix(second, "onedrive - ") || strings.HasPrefix(second, "onedrive-") {
			err := fmt.Errorf("%w (OneDrive directory): %s", ErrUserPersonalDataProtected, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleUserPersonalData,
				Reason:         err.Error(),
				Err:            err,
			}
		}

		// 6.4 保护 Downloads 容器目录本身（允许用户在大文件分析器中手动删除 Downloads\xxx.iso，但禁止删除 Downloads 文件夹本身）
		if second == "downloads" && len(parts) == 2 {
			err := fmt.Errorf("%w (User Downloads root container): %s", ErrProtectedContainerRoot, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleProtectedContainerRoot,
				Reason:         err.Error(),
				Err:            err,
			}
		}

		// 6.5 保护 AppData 容器层级本身与 UsrClass.dat*，以及主流浏览器核心隐私数据（书签、密码、Cookie）
		if second == "appdata" {
			// 禁止整体删除 AppData、AppData\Local、AppData\LocalLow、AppData\Roaming 或 AppData\Local\Temp 容器根本身
			if len(parts) == 2 ||
				(len(parts) == 3 && (parts[2] == "local" || parts[2] == "locallow" || parts[2] == "roaming")) ||
				(len(parts) == 4 && parts[2] == "local" && parts[3] == "temp") {
				err := fmt.Errorf("%w (AppData/Temp container root): %s", ErrProtectedContainerRoot, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleProtectedContainerRoot,
					Reason:         err.Error(),
					Err:            err,
				}
			}

			// 保护 AppData\Local\Microsoft\Windows\UsrClass.dat*
			if len(parts) == 6 && parts[2] == "local" && parts[3] == "microsoft" && parts[4] == "windows" &&
				strings.HasPrefix(parts[5], "usrclass.dat") {
				err := fmt.Errorf("%w (user class registry hive): %s", ErrSystemProtected, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleSystemCore,
					Reason:         err.Error(),
					Err:            err,
				}
			}

			// 保护 Chrome / Edge / Firefox 的书签、密码、Cookie 与配置库（严禁触碰）
			if blocked, dec := checkBrowserProfileProtection(parts[2:], candidate, norm, resolved); blocked {
				return true, dec
			}
		}
	}

	return false, Decision{}
}

// chromiumSensitiveNames 为 Chromium 内核浏览器（Chrome / Edge）绝不可删除的用户核心隐私文件名或目录名。
var chromiumSensitiveNames = map[string]struct{}{
	"bookmarks":          {},
	"bookmarks.bak":      {},
	"bookmarks.msbak":    {},
	"login data":         {},
	"login data-journal": {},
	"login data for account":         {},
	"login data for account-journal": {},
	"cookies":            {},
	"cookies-journal":    {},
	"web data":           {},
	"web data-journal":   {},
	"history":            {},
	"history-journal":    {},
	"favicons":           {},
	"favicons-journal":   {},
	"preferences":        {},
	"secure preferences": {},
	"local state":        {},
	"sessions":           {},
	"extensions":         {},
	"local extension settings": {},
	"sync data":          {},
}

// firefoxSensitiveNames 为 Firefox 浏览器配置目录中绝不可删除的书签、密码与 Cookie 数据库。
var firefoxSensitiveNames = map[string]struct{}{
	"places.sqlite":         {},
	"places.sqlite-wal":     {},
	"places.sqlite-shm":     {},
	"favicons.sqlite":       {},
	"favicons.sqlite-wal":   {},
	"cookies.sqlite":        {},
	"cookies.sqlite-wal":    {},
	"cookies.sqlite-shm":    {},
	"key4.db":               {},
	"key3.db":               {},
	"logins.json":           {},
	"logins-backup.json":    {},
	"cert9.db":              {},
	"prefs.js":              {},
	"user.js":               {},
	"formhistory.sqlite":    {},
	"permissions.sqlite":    {},
	"content-prefs.sqlite":  {},
	"bookmarkbackups":       {},
	"sessionstore-backups":  {},
	"sessionstore.jsonlz4":  {},
}

// checkBrowserProfileProtection 校验 AppData 子路径（parts 从 local/roaming 开始）是否触碰浏览器书签、密码或 Cookie。
// 仅允许清理明确属于缓存的目录（如 Cache、Code Cache、GPUCache、ShaderCache、DawnCache、GrShaderCache、Service Worker\CacheStorage、cache2 等）。
func checkBrowserProfileProtection(appDataSub []string, candidate, norm, resolved string) (bool, Decision) {
	// Chromium 系列：
	// local\google\chrome\user data\...
	// local\microsoft\edge\user data\...
	if len(appDataSub) >= 4 && appDataSub[0] == "local" && appDataSub[3] == "user data" &&
		((appDataSub[1] == "google" && appDataSub[2] == "chrome") ||
			(appDataSub[1] == "microsoft" && appDataSub[2] == "edge")) {
		// 禁止整体删除 User Data 根目录或 Profile 根目录本身（如 User Data\Default）
		if len(appDataSub) <= 5 {
			err := fmt.Errorf("%w (browser profile root): %s", ErrBrowserUserDataProtected, candidate)
			return true, Decision{
				Allowed:        false,
				NormalizedPath: norm,
				ResolvedPath:   resolved,
				Rule:           RuleBrowserSensitiveData,
				Reason:         err.Error(),
				Err:            err,
			}
		}
		// 检查 User Data 下任意层级是否命中书签、密码库、Network\Cookies 等敏感项
		for idx := 4; idx < len(appDataSub); idx++ {
			seg := appDataSub[idx]
			if _, ok := chromiumSensitiveNames[seg]; ok {
				err := fmt.Errorf("%w (%s): %s", ErrBrowserUserDataProtected, seg, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleBrowserSensitiveData,
					Reason:         err.Error(),
					Err:            err,
				}
			}
			// Chromium 新版将 Cookies 存放在 `<Profile>\Network\Cookies`：禁止整体删除 `<Profile>\Network` 目录
			if idx == 5 && seg == "network" && len(appDataSub) == 6 {
				err := fmt.Errorf("%w (browser Network cookie directory): %s", ErrBrowserUserDataProtected, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleBrowserSensitiveData,
					Reason:         err.Error(),
					Err:            err,
				}
			}
		}
	}

	// Firefox 系列：
	// roaming\mozilla\firefox\profiles\<profile>\...
	// local\mozilla\firefox\profiles\<profile>\...（cache2 通常位于 Local，敏感库位于 Roaming，双重兜底）
	if len(appDataSub) >= 3 && (appDataSub[0] == "roaming" || appDataSub[0] == "local") &&
		appDataSub[1] == "mozilla" && appDataSub[2] == "firefox" {
		if appDataSub[0] == "roaming" {
			// Roaming\Mozilla\Firefox 存放 profiles.ini、书签、密码与 Cookie，整个 Roaming\Mozilla\Firefox 均严禁删除缓存外文件
			if len(appDataSub) <= 5 {
				err := fmt.Errorf("%w (Firefox roaming profile root): %s", ErrBrowserUserDataProtected, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleBrowserSensitiveData,
					Reason:         err.Error(),
					Err:            err,
				}
			}
		}
		for idx := 3; idx < len(appDataSub); idx++ {
			seg := appDataSub[idx]
			if _, ok := firefoxSensitiveNames[seg]; ok {
				err := fmt.Errorf("%w (%s): %s", ErrBrowserUserDataProtected, seg, candidate)
				return true, Decision{
					Allowed:        false,
					NormalizedPath: norm,
					ResolvedPath:   resolved,
					Rule:           RuleBrowserSensitiveData,
					Reason:         err.Error(),
					Err:            err,
				}
			}
		}
	}

	return false, Decision{}
}

func (g *Guard) registerUserProfileRules(profileDir string) {
	norm, err := NormalizeWindowsPath(profileDir)
	if err != nil || isDriveRoot(norm) {
		return
	}
	g.addExact(norm, RuleProtectedAncestor, ErrProtectedAncestor, "Current User Profile root")
	for folder, label := range userProtectedPersonalFolders {
		g.addSubtree(filepath.Join(norm, folder), RuleUserPersonalData, ErrUserPersonalDataProtected, label)
	}
}

func (g *Guard) addSubtree(dirPath string, rule RuleCode, ruleErr error, label string) {
	norm, err := NormalizeWindowsPath(dirPath)
	if err != nil || isDriveRoot(norm) {
		return
	}
	lower := strings.ToLower(strings.TrimRight(norm, `\`))
	for _, existing := range g.subtrees {
		if existing.prefix == lower {
			return
		}
	}
	g.subtrees = append(g.subtrees, protectedSubtree{
		prefix: lower,
		rule:   rule,
		err:    ruleErr,
		label:  label,
	})
}

func (g *Guard) addExact(p string, rule RuleCode, ruleErr error, label string) {
	norm, err := NormalizeWindowsPath(p)
	if err != nil || isDriveRoot(norm) {
		return
	}
	lower := strings.ToLower(strings.TrimRight(norm, `\`))
	g.exacts[lower] = protectedExact{
		path:  lower,
		rule:  rule,
		err:   ruleErr,
		label: label,
	}
}

func isSameOrDescendant(candidateLower, prefixLower string) bool {
	if candidateLower == prefixLower {
		return true
	}
	return strings.HasPrefix(candidateLower, prefixLower+`\`)
}

func isStrictAncestor(candidateLower, protectedLower string) bool {
	return strings.HasPrefix(protectedLower, candidateLower+`\`)
}

func collectUniqueNormalizedDirs(rawList []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, item := range rawList {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		norm, err := NormalizeWindowsPath(item)
		if err != nil || isDriveRoot(norm) {
			continue
		}
		key := strings.ToLower(strings.TrimRight(norm, `\`))
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

func collectUniqueSystemDrives() []string {
	drives := []string{`C:\`}
	if sd := strings.TrimSpace(os.Getenv("SystemDrive")); len(sd) == 2 && isASCIIAlpha(sd[0]) && sd[1] == ':' {
		d := strings.ToUpper(sd[:1]) + `:\`
		if d != `C:\` {
			drives = append(drives, d)
		}
	}
	return drives
}

func toLowerTrimmedSlice(list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		out = append(out, strings.ToLower(strings.TrimRight(s, `\`)))
	}
	return out
}
