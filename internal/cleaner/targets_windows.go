//go:build windows

package cleaner

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"cleanc/internal/safety"
)

// CleanTier 标识清理项所属安全分级。
type CleanTier string

const (
	// TierSafe 层级一：安全清理（默认勾选，零风险）。
	TierSafe CleanTier = "safe"
	// TierDeep 层级二：深度清理（默认不勾选，需用户二次确认，具体执行器由 Task 2.2 sysopt 扩展）。
	TierDeep CleanTier = "deep"
)

// 固定分类 ID 常量，前后端共用。
const (
	CatUserTemp     = "user_temp"
	CatSystemTemp   = "system_temp"
	CatRecycleBin   = "recycle_bin"
	CatBrowserCache = "browser_cache"
	CatThumbnails   = "thumbnails"
	CatWERReports   = "wer_reports"
	CatSystemLogs   = "system_logs"
)

// TargetKind 定义扫描子项的底层类型。
type TargetKind string

const (
	TargetKindDirectory  TargetKind = "directory"   // 递归扫描目录下符合规则的文件
	TargetKindRecycleBin TargetKind = "recycle_bin" // 通过 SHQueryRecycleBinW / SHEmptyRecycleBinW 操作
)

// SubTargetSpec 描述分类下的一个具体扫描子项规则。
type SubTargetSpec struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Description   string     `json:"description"`
	Kind          TargetKind `json:"kind"`
	Drive         string     `json:"drive,omitempty"`         // Kind == TargetKindRecycleBin 时使用（默认 "C:\"）
	Roots         []string   `json:"-"`                       // 待扫描根目录列表
	Recursive     bool       `json:"-"`                       // 是否递归子目录
	FilePrefixes  []string   `json:"-"`                       // 可选文件名前缀过滤（小写，如 "thumbcache_"）
	AllowedExts   []string   `json:"-"`                       // 可选扩展名白名单过滤（小写，如 ".log", ".tmp"）
	RemoveEmptySubdirs bool  `json:"-"`                       // 彻底删除模式下是否顺带清理内部已变空的子文件夹（绝不删 Root 本身）
}

// CategorySpec 描述主界面树状清理列表中的一个一级分类。
type CategorySpec struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Tier           CleanTier       `json:"tier"`
	DefaultChecked bool            `json:"defaultChecked"`
	SubTargets     []SubTargetSpec `json:"subTargets"`
}

// DefaultSafeCategorySpecs 构建层级一【安全清理】的完整标准扫描规则树。
// 严格遵守安全边界：
//   - 浏览器仅定位各 Profile 下明确的缓存目录（Cache / Code Cache / GPUCache / cache2 等），绝不触碰书签、密码与 Cookie；
//   - 系统旧日志与用户/系统 Temp 目录严格隔离路径，杜绝重复统计。
func DefaultSafeCategorySpecs() []CategorySpec {
	winRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	progData := strings.TrimSpace(os.Getenv("ProgramData"))
	if progData == "" {
		progData = `C:\ProgramData`
	}
	localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localAppData == "" {
		if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
			localAppData = filepath.Join(up, `AppData\Local`)
		}
	}

	userTempRoots := uniqueCleanDirs([]string{
		os.Getenv("TEMP"),
		os.Getenv("TMP"),
		joinIfBase(localAppData, "Temp"),
	})

	chromeCacheRoots := discoverChromiumCacheDirs(joinIfBase(localAppData, `Google\Chrome\User Data`))
	edgeCacheRoots := discoverChromiumCacheDirs(joinIfBase(localAppData, `Microsoft\Edge\User Data`))
	firefoxCacheRoots := discoverFirefoxCacheDirs(joinIfBase(localAppData, `Mozilla\Firefox\Profiles`))

	return []CategorySpec{
		{
			ID:             CatUserTemp,
			Name:           "用户临时文件",
			Description:    "当前账户日常运行软件解压与遗留的临时缓存（%TEMP%），正在使用的文件将自动跳过",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:                 "user_temp:local",
					Name:               "当前用户 Temp 目录",
					Description:        "%LOCALAPPDATA%\\Temp",
					Kind:               TargetKindDirectory,
					Roots:              userTempRoots,
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
			},
		},
		{
			ID:             CatSystemTemp,
			Name:           "系统临时文件",
			Description:    "Windows 系统服务与安装程序遗留的临时文件（C:\\Windows\\Temp）",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:                 "system_temp:windows",
					Name:               "Windows 系统 Temp 目录",
					Description:        filepath.Join(winRoot, "Temp"),
					Kind:               TargetKindDirectory,
					Roots:              []string{filepath.Join(winRoot, "Temp")},
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
			},
		},
		{
			ID:             CatRecycleBin,
			Name:           "Windows 回收站",
			Description:    "已删除但仍占用 C 盘空间的回收站文件（仅清空 C 盘回收站，不影响其他分区）",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:          "recycle_bin:c_drive",
					Name:        "C 盘回收站",
					Description: "C:\\$Recycle.Bin",
					Kind:        TargetKindRecycleBin,
					Drive:       `C:\`,
				},
			},
		},
		{
			ID:             CatBrowserCache,
			Name:           "主流浏览器缓存",
			Description:    "Chrome、Edge、Firefox 网页图片与编译脚本缓存（严格保护书签、保存密码、历史与 Cookie）",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:                 "browser_cache:chrome",
					Name:               "Google Chrome 网页与 GPU 缓存",
					Description:        "Chrome Cache / Code Cache / GPUCache / Service Worker Cache",
					Kind:               TargetKindDirectory,
					Roots:              chromeCacheRoots,
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
				{
					ID:                 "browser_cache:edge",
					Name:               "Microsoft Edge 网页与 GPU 缓存",
					Description:        "Edge Cache / Code Cache / GPUCache / Service Worker Cache",
					Kind:               TargetKindDirectory,
					Roots:              edgeCacheRoots,
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
				{
					ID:                 "browser_cache:firefox",
					Name:               "Mozilla Firefox 磁盘缓存",
					Description:        "Firefox Local Profiles cache2 / startupCache",
					Kind:               TargetKindDirectory,
					Roots:              firefoxCacheRoots,
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
			},
		},
		{
			ID:             CatThumbnails,
			Name:           "Windows 缩略图缓存",
			Description:    "资源管理器生成的图片/视频预览缩略图缓存（Explorer 正在占用的活跃库将安全跳过）",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:           "thumbnails:explorer",
					Name:         "Explorer 缩略图数据库",
					Description:  "thumbcache_*.db",
					Kind:         TargetKindDirectory,
					Roots:        nonEmptySlice(joinIfBase(localAppData, `Microsoft\Windows\Explorer`)),
					Recursive:    false,
					FilePrefixes: []string{"thumbcache_"},
					AllowedExts:  []string{".db"},
				},
			},
		},
		{
			ID:             CatWERReports,
			Name:           "系统错误报告与崩溃转储 (WER)",
			Description:    "应用程序崩溃后积压的诊断报告队列与用户态 CrashDumps 转储文件",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:                 "wer_reports:system",
					Name:               "系统级 Windows 错误报告 (ProgramData WER)",
					Description:        "WER ReportArchive / ReportQueue / Temp",
					Kind:               TargetKindDirectory,
					Roots: []string{
						filepath.Join(progData, `Microsoft\Windows\WER\ReportArchive`),
						filepath.Join(progData, `Microsoft\Windows\WER\ReportQueue`),
						filepath.Join(progData, `Microsoft\Windows\WER\Temp`),
					},
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
				{
					ID:                 "wer_reports:user",
					Name:               "当前用户错误报告与 CrashDumps",
					Description:        "%LOCALAPPDATA%\\Microsoft\\Windows\\WER & CrashDumps",
					Kind:               TargetKindDirectory,
					Roots: uniqueCleanDirs([]string{
						joinIfBase(localAppData, `Microsoft\Windows\WER\ReportArchive`),
						joinIfBase(localAppData, `Microsoft\Windows\WER\ReportQueue`),
						joinIfBase(localAppData, `Microsoft\Windows\WER\Temp`),
						joinIfBase(localAppData, `CrashDumps`),
					}),
					Recursive:          true,
					RemoveEmptySubdirs: true,
				},
			},
		},
		{
			ID:             CatSystemLogs,
			Name:           "系统旧日志与诊断跟踪文件",
			Description:    "Windows CBS / DISM / Panther / Debug 目录下的历史诊断日志（*.log / *.tmp / *.old）",
			Tier:           TierSafe,
			DefaultChecked: true,
			SubTargets: []SubTargetSpec{
				{
					ID:          "system_logs:windows_logs",
					Name:        "Windows 历史组件与安装日志",
					Description: "Windows\\Logs, Windows\\Debug, Windows\\Panther (*.log / *.tmp / *.old)",
					Kind:        TargetKindDirectory,
					Roots: []string{
						filepath.Join(winRoot, "Logs"),
						filepath.Join(winRoot, "debug"),
						filepath.Join(winRoot, "Panther"),
					},
					Recursive:   true,
					AllowedExts: []string{".log", ".tmp", ".old", ".bak"},
				},
			},
		},
	}
}

// discoverChromiumCacheDirs 枚举 Chrome 或 Edge 的 User Data 下所有 Profile（Default、Profile *、Guest Profile）的纯缓存子目录。
func discoverChromiumCacheDirs(userDataDir string) []string {
	if userDataDir == "" {
		return nil
	}
	entries, err := os.ReadDir(userDataDir)
	if err != nil {
		return nil
	}

	// User Data 顶层纯着色器缓存目录
	var dirs []string
	for _, topCache := range []string{"ShaderCache", "GrShaderCache", "GraphiteDawnCache"} {
		dirs = append(dirs, filepath.Join(userDataDir, topCache))
	}

	// 各用户 Profile 内部明确属于纯缓存的子目录（绝不包含 Network、Local Storage、Sessions、IndexedDB 等）
	profileCacheRelDirs := []string{
		`Cache`,
		`Code Cache`,
		`GPUCache`,
		`DawnCache`,
		`DawnGraphiteCache`,
		`DawnWebGPUCache`,
		`ShaderCache`,
		`GrShaderCache`,
		`Service Worker\CacheStorage`,
		`Service Worker\ScriptCache`,
	}

	for _, e := range entries {
		if !e.IsDir() || e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			continue
		}
		nameLower := strings.ToLower(e.Name())
		isProfile := nameLower == "default" ||
			nameLower == "guest profile" ||
			nameLower == "system profile" ||
			strings.HasPrefix(nameLower, "profile ")
		if !isProfile {
			continue
		}
		profRoot := filepath.Join(userDataDir, e.Name())
		if isRP, rpErr := safety.IsReparsePoint(profRoot); rpErr != nil || isRP {
			continue
		}
		for _, rel := range profileCacheRelDirs {
			dirs = append(dirs, filepath.Join(profRoot, rel))
		}
	}
	return uniqueCleanDirs(dirs)
}

// discoverFirefoxCacheDirs 枚举 AppData\Local\Mozilla\Firefox\Profiles 下各 Profile 的纯缓存子目录。
func discoverFirefoxCacheDirs(profilesRoot string) []string {
	if profilesRoot == "" {
		return nil
	}
	entries, err := os.ReadDir(profilesRoot)
	if err != nil {
		return nil
	}

	cacheSubNames := []string{
		"cache2",
		"startupCache",
		"jumpListCache",
		"OfflineCache",
		"thumbnails",
	}

	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			continue
		}
		profDir := filepath.Join(profilesRoot, e.Name())
		if isRP, rpErr := safety.IsReparsePoint(profDir); rpErr != nil || isRP {
			continue
		}
		for _, sub := range cacheSubNames {
			dirs = append(dirs, filepath.Join(profDir, sub))
		}
	}
	return uniqueCleanDirs(dirs)
}

func joinIfBase(base, rel string) string {
	if strings.TrimSpace(base) == "" {
		return ""
	}
	return filepath.Join(base, rel)
}

func nonEmptySlice(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{s}
}

func uniqueCleanDirs(raw []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		cleaned := filepath.Clean(r)
		key := strings.ToLower(cleaned)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, cleaned)
		}
	}
	return out
}
