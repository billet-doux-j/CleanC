// Package analyzer 实现类 WizTree / SpaceSniffer 风格的轻量级高速磁盘空间分析引擎：
//  1. 直接基于 Win32 FindFirstFileExW (FindExInfoBasic + FIND_FIRST_EX_LARGE_FETCH) 零额外 Stat 系统调用并发遍历磁盘；
//  2. 自动跳过重解析点（Symlink / NTFS Junction）与未落盘云端占位文件（OneDrive RecallOnDataAccess），避免死循环与虚高统计；
//  3. 无死锁多协程工作栈汇总完整目录树占比（支持毫秒级下钻子目录）与无锁局部最小堆归并 Top N 大文件排行榜（支持 >100MB / >500MB / >1GB 秒级筛选）；
//  4. 提供 Explorer 高亮定位（`explorer.exe /select,"..."`）以及受 `safety.Guard` 硬白名单与二次确认保护的单文件/目录移入回收站或彻底删除。
package analyzer
