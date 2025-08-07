package Plugins

import (
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins/adapter"
)

// RedisScan 执行Redis服务扫描
// 现在完全使用新的插件架构
func RedisScan(info *common.HostInfo) error {
	// 使用新的插件架构
	if adapter.TryNewArchitecture("redis", info) {
		return nil // 新架构处理成功
	}
	
	// 如果新架构不支持，记录错误（理论上不应该发生）
	common.LogError("Redis插件新架构不可用，请检查插件注册")
	return nil
}