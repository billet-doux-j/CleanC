// Package cleaner 实现 CleanC 的 C 盘容量采集、并发分级可清理项扫描器与双模式容错删除执行器：
//  1. 基于 Win32 GetDiskFreeSpaceEx 高精度读取 C 盘总容量、已用与可用空间；
//  2. 层级一【安全清理】多协程并发扫描（用户 %TEMP%、系统 Windows\Temp、Windows 回收站、Chrome/Edge/Firefox 缓存、缩略图缓存、WER 错误报告、系统旧日志），全程跳过重解析点并经由 safety.Guard 白名单校验与全局去重；
//  3. 支持“直接彻底删除（permanent）”与“移入回收站（recycle_bin，基于 shell32 SHFileOperationW 批量缓冲 + 单文件回退）”双模式，遇到进程锁定文件（Sharing Violation / Access Denied）自动安全跳过并记入 logger.Session。
package cleaner
