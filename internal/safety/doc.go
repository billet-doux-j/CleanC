// Package safety 提供 CleanC 最高优先级的底层安全防护能力：
//  1. Windows 路径规范化、短路径（8.3）展开、重解析点（Symlink/Junction）识别与防穿透解析；
//  2. 硬编码核心系统目录、Program Files、个人文档目录与浏览器隐私数据白名单拦截器；
//  3. Windows UAC 管理员令牌权限（Elevation / Administrators Group）检测。
package safety
