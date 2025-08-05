package common

import "github.com/shadow1ng/fscan/common/core"

/*
Types.go - 类型定义（向后兼容层）

此文件保持向后兼容，实际类型定义和插件系统已迁移到Core/Plugin.go
*/

// =============================================================================
// 向后兼容的类型别名
// =============================================================================

// HostInfo 主机信息结构 - 引用Core包中的定义
type HostInfo = core.HostInfo

// ScanPlugin 扫描插件结构 - 引用Core包中的定义
type ScanPlugin = core.ScanPlugin

// =============================================================================
// 向后兼容的插件类型常量
// =============================================================================

const (
	PluginTypeService = core.PluginTypeService // 服务类型插件
	PluginTypeWeb     = core.PluginTypeWeb     // Web类型插件
	PluginTypeLocal   = core.PluginTypeLocal   // 本地类型插件
	PluginTypeBrute   = core.PluginTypeBrute   // 暴力破解插件
	PluginTypePoc     = core.PluginTypePoc     // POC验证插件
	PluginTypeScan    = core.PluginTypeScan    // 扫描探测插件
)

// =============================================================================
// 向后兼容的插件管理函数
// =============================================================================

// RegisterPlugin 注册插件到全局管理器 - 保持向后兼容
func RegisterPlugin(name string, plugin ScanPlugin) {
	if err := core.RegisterPlugin(name, plugin); err != nil {
		// 注册失败时记录错误，但不中断程序
		LogError("Failed to register plugin " + name + ": " + err.Error())
	}
}

// GetGlobalPluginManager 获取全局插件管理器
func GetGlobalPluginManager() *core.PluginManager {
	return core.GetGlobalPluginManager()
}

// 向后兼容的全局变量 - 引用Core包中的定义
var PluginManager = core.LegacyPluginManager
