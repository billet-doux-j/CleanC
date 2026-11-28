// Package scheduler 封装基于 Windows 原生任务计划程序（schtasks.exe）的定时自动安全清理管理。
// 严格遵守安全红线：
//  1. 绝不写入注册表 Run/RunOnce 开机自启项，绝不写入启动文件夹，绝不常驻后台托盘；
//  2. 仅在用户显式启用时注册周期任务（每周 / 每月），且命令行固定仅触发安全清理（--silent-safe-clean）；
//  3. 子进程调用全程启用 HideWindow 防黑框闪烁，并自动解码本地 ANSI/GBK 控制台输出为 UTF-8。
package scheduler
