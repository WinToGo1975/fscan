package Plugins

import (
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins/adapter"
)

// SshScan 扫描SSH服务弱密码
// 现在完全使用新的插件架构
func SshScan(info *common.HostInfo) error {
	// 使用新的插件架构
	if adapter.TryNewArchitecture("ssh", info) {
		return nil // 新架构处理成功
	}
	
	// 如果新架构不支持，记录错误（理论上不应该发生）
	common.LogError("SSH插件新架构不可用，请检查插件注册")
	return nil
}