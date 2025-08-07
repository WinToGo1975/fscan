package Plugins

import (
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins/adapter"
)

// MysqlScan 执行MySQL服务扫描
// 现在完全使用新的插件架构
func MysqlScan(info *common.HostInfo) error {
	// 使用新的插件架构
	if adapter.TryNewArchitecture("mysql", info) {
		return nil // 新架构处理成功
	}
	
	// 如果新架构不支持，记录错误（理论上不应该发生）
	common.LogError("MySQL插件新架构不可用，请检查插件注册")
	return nil
}