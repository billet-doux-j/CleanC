// Package procrun 封装 Windows 无黑框外部系统命令执行器，
// 基于内核级 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) 与进程快照树递归清理，
// 确保 Dism.exe / DismHost.exe、powercfg.exe、schtasks.exe 等子进程树在超时或取消时被可靠强杀且绝不阻塞管道。
package procrun
