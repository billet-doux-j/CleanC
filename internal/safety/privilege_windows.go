//go:build windows

package safety

import (
	"golang.org/x/sys/windows"
)

// PrivilegeStatus 描述当前进程在 Windows 下的管理员权限状态。
type PrivilegeStatus struct {
	IsElevated   bool `json:"isElevated"`   // 当前进程访问令牌是否已通过 UAC 提权
	IsAdminGroup bool `json:"isAdminGroup"` // 当前有效令牌是否启用 Builtin Administrators 组 SID (S-1-5-32-544)
	IsAdmin      bool `json:"isAdmin"`      // 综合判定是否具备管理员执行权限
}

// CheckPrivilege 检测当前进程是否拥有 Windows 管理员权限。
// 同时结合 Token.IsElevated() 与 CheckTokenMembership(S-1-5-32-544) 双重校验，
// 兼容标准 UAC 提权、SYSTEM 计划任务上下文以及禁用 UAC 的系统环境。
func CheckPrivilege() PrivilegeStatus {
	var status PrivilegeStatus

	token := windows.GetCurrentProcessToken()
	status.IsElevated = token.IsElevated()

	var adminSID *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&adminSID,
	)
	if err == nil {
		defer windows.FreeSid(adminSID)
		// Token(0) 表示使用调用线程的有效模拟令牌或进程主令牌进行启用态 SID 检查
		if member, mErr := windows.Token(0).IsMember(adminSID); mErr == nil {
			status.IsAdminGroup = member
		}
	}

	status.IsAdmin = status.IsElevated || status.IsAdminGroup
	return status
}

// IsAdmin 返回当前进程是否具备管理员权限。
func IsAdmin() bool {
	return CheckPrivilege().IsAdmin
}
