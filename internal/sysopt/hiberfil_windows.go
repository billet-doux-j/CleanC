//go:build windows

package sysopt

import (
	"context"
	"time"

	"cleanc/internal/logger"

	"golang.org/x/sys/windows/registry"
)

const (
	defaultPowercfgTimeout = 20 * time.Second
	defaultHiberfilPath    = `C:\hiberfil.sys`
)

// HibernationStatus 描述本机休眠功能与 C:\hiberfil.sys 的实时状态。
type HibernationStatus struct {
	Enabled      bool   `json:"enabled"`      // 当前是否已开启休眠（存在 hiberfil.sys 或注册表 HibernateEnabled==1）
	FileExists   bool   `json:"fileExists"`   // C:\hiberfil.sys 是否实际存在于磁盘
	HiberfilPath string `json:"hiberfilPath"` // 固定为 C:\hiberfil.sys
	SizeBytes    int64  `json:"sizeBytes"`    // 当前占用字节数（关闭后为 0）
	SizeHuman    string `json:"sizeHuman"`
}

// HibernationResult 描述执行 powercfg -h on/off 后的变更结果。
type HibernationResult struct {
	Action     string            `json:"action"`     // "powercfg -h off" | "powercfg -h on"
	FreedBytes int64             `json:"freedBytes"` // 关闭休眠时实际释放的字节数
	FreedHuman string            `json:"freedHuman"`
	Status     HibernationStatus `json:"status"`
}

// GetHibernationStatus 无副作用读取当前 C:\hiberfil.sys 大小与注册表休眠开关状态（耗时 < 1ms）。
func (m *Manager) GetHibernationStatus() HibernationStatus {
	exists, size := m.fileSizer(m.hiberfilPath)
	regEnabled := readHibernateRegistryFlag()

	return HibernationStatus{
		Enabled:      exists || regEnabled,
		FileExists:   exists,
		HiberfilPath: m.hiberfilPath,
		SizeBytes:    size,
		SizeHuman:    logger.FormatBytes(size),
	}
}

// SetHibernation 通过官方 `System32\powercfg.exe -h on/off` 一键开启或关闭系统休眠，释放或恢复数 GB C 盘空间。
func (m *Manager) SetHibernation(ctx context.Context, enable bool) (HibernationResult, error) {
	if !m.adminCheck() {
		return HibernationResult{}, ErrAdminRequired
	}

	before := m.GetHibernationStatus()
	flag := "off"
	if enable {
		flag = "on"
	}
	actionDesc := "powercfg -h " + flag

	runCtx, cancel := context.WithTimeout(ctx, defaultPowercfgTimeout)
	defer cancel()

	powercfgExe := resolveSystem32Binary("powercfg.exe")
	out, _, err := m.runner.Run(runCtx, powercfgExe, "-h", flag)
	if err != nil {
		return HibernationResult{}, formatCommandFailure(actionDesc, err, out)
	}

	after := m.GetHibernationStatus()
	var freed int64
	if !enable && before.SizeBytes > after.SizeBytes {
		freed = before.SizeBytes - after.SizeBytes
	}

	return HibernationResult{
		Action:     actionDesc,
		FreedBytes: freed,
		FreedHuman: logger.FormatBytes(freed),
		Status:     after,
	}, nil
}

func readHibernateRegistryFlag() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Power`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	val, _, err := k.GetIntegerValue("HibernateEnabled")
	if err != nil {
		return false
	}
	return val == 1
}
