// Package sysopt 实现 CleanC 层级二【深度清理 / 系统级瘦身】模块：
//  1. Windows 更新下载缓存清理（安全启停 wuauserv 服务，仅清理 SoftwareDistribution\Download，保留历史记录 DataStore）；
//  2. WinSxS 组件存储清理（封装 System32\Dism.exe /Online /Cleanup-Image /StartComponentCleanup /NoRestart，带超时控制与无黑框执行）；
//  3. 休眠文件 hiberfil.sys 状态检测与一键释放/恢复（封装 System32\powercfg.exe -h off/on，支持读取内核独占锁定的 hiberfil.sys 真实大小）；
//  4. 系统传递优化缓存（Delivery Optimization）与显卡/硬件驱动解压安装包残留（C:\NVIDIA、C:\AMD 等）扫描与清理。
package sysopt
