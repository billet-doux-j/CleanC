package main

import (
	"embed"
	"fmt"
	"log"
	"os"
	"strings"

	"cleanc/internal/scheduler"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()

	// 支持无副作用的 --version 元信息查询（便于构建脚本与管理员命令行快速冒烟校验）
	if hasFlagArg(os.Args[1:], "--version") {
		meta := app.GetAppMeta()
		fmt.Printf("%s v%s (%s/%s, %s)\n", meta.Name, meta.Version, meta.OS, meta.Arch, meta.GoVersion)
		os.Exit(0)
	}

	// 若由 Windows 任务计划程序（schtasks）通过 --silent-safe-clean 触发：
	// 执行单次无界面安全清理后立即退出，绝不弹窗、绝不常驻后台。
	if hasSilentCleanArg(os.Args[1:]) {
		if err := app.RunSilentSafeCleanCLI(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}

	err := wails.Run(&options.App{
		Title:     "CleanC — Windows C盘空间分析与安全清理",
		Width:     1120,
		Height:    740,
		MinWidth:  960,
		MinHeight: 640,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		// 主背景色 #0D1117，防止 WebView2 冷启动白屏闪烁
		BackgroundColour: &options.RGBA{R: 13, G: 17, B: 23, A: 255},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.Dark,
		},
	})
	if err != nil {
		log.Fatal("Error starting CleanC:", err)
	}
}

func hasSilentCleanArg(args []string) bool {
	return hasFlagArg(args, scheduler.SilentCleanArg)
}

func hasFlagArg(args []string, target string) bool {
	for _, a := range args {
		if strings.EqualFold(strings.TrimSpace(a), target) {
			return true
		}
	}
	return false
}
