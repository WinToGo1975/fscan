package core

import (
	"fmt"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
	"strings"
)

// PluginFilterType 插件过滤类型
type PluginFilterType int

const (
	FilterNone    PluginFilterType = iota // 不过滤
	FilterLocal                          // 仅本地插件
	FilterService                        // 仅服务插件（排除本地）
	FilterWeb                            // 仅Web插件
)

// BaseScanStrategy 扫描策略基础类
type BaseScanStrategy struct {
	strategyName string
	filterType   PluginFilterType
}

// NewBaseScanStrategy 创建基础扫描策略
func NewBaseScanStrategy(name string, filterType PluginFilterType) *BaseScanStrategy {
	return &BaseScanStrategy{
		strategyName: name,
		filterType:   filterType,
	}
}

// GetPlugins 获取插件列表（简化版）
func (b *BaseScanStrategy) GetPlugins() ([]string, bool) {
	// 如果指定了特定插件且不是"all"
	if common.ScanMode != "" && common.ScanMode != "all" {
		requestedPlugins := parsePluginList(common.ScanMode)
		if len(requestedPlugins) == 0 {
			requestedPlugins = []string{common.ScanMode}
		}

		// 验证插件是否存在
		var validPlugins []string
		for _, name := range requestedPlugins {
			if b.pluginExists(name) {
				validPlugins = append(validPlugins, name)
			}
		}

		return validPlugins, true
	}

	// 未指定或使用"all"：根据策略类型获取对应插件
	return b.getPluginsByFilterType(), false
}

// IsPluginApplicable 判断插件是否适用（传统接口兼容）
func (b *BaseScanStrategy) IsPluginApplicable(plugin common.ScanPlugin, targetPort int, isCustomMode bool) bool {
	// 自定义模式下运行所有明确指定的插件
	if isCustomMode {
		return true
	}

	// 检查插件类型过滤
	switch b.filterType {
	case FilterLocal:
		return plugin.HasType(common.PluginTypeLocal)
	case FilterService:
		// 服务扫描排除本地插件，允许服务和Web插件
		return !plugin.HasType(common.PluginTypeLocal)
	case FilterWeb:
		return plugin.HasType(common.PluginTypeWeb)
	default:
		return true
	}
}

// IsPluginApplicableByName 根据插件名称判断是否适用（简化版）
func (b *BaseScanStrategy) IsPluginApplicableByName(pluginName string, targetHost string, targetPort int, isCustomMode bool) bool {
	// 首先检查插件是否存在
	if !b.pluginExists(pluginName) {
		return false
	}

	// 检查端口匹配和过滤器类型
	return b.isPluginApplicableToPortWithHost(pluginName, targetHost, targetPort) && b.isPluginPassesFilterType(pluginName, isCustomMode)
}

// pluginExists 检查插件是否存在，不创建实例
func (b *BaseScanStrategy) pluginExists(pluginName string) bool {
	// 使用统一插件系统的Exists方法，避免创建实例和遍历
	return plugins.Exists(pluginName)
}

// getPluginPorts 获取插件端口列表
func (b *BaseScanStrategy) getPluginPorts(pluginName string) []int {
	// 使用统一插件系统获取端口信息
	return plugins.GetPluginPorts(pluginName)
}

// isWebPlugin 判断是否为Web插件
func (b *BaseScanStrategy) isWebPlugin(pluginName string) bool {
	// 已知的Web插件列表
	webPlugins := []string{"webtitle", "webpoc"}
	for _, webPlugin := range webPlugins {
		if pluginName == webPlugin {
			return true
		}
	}
	return false
}

// isLocalPlugin 判断是否为本地插件
func (b *BaseScanStrategy) isLocalPlugin(pluginName string) bool {
	// 已知的本地插件列表（从RegisterLocalPlugin调用中获取）
	localPlugins := []string{
		"avdetect", "crontask", "cleaner", "dcinfo", "envinfo", "forwardshell",
		"minidump", "socks5proxy", "shellenv", "downloader", "reverseshell",
		"systemdservice", "fileinfo", "keylogger", "winwmi", "winstartup",
		"winschtask", "systeminfo", "winregistry", "ldpreload", "winservice",
	}
	for _, localPlugin := range localPlugins {
		if pluginName == localPlugin {
			return true
		}
	}
	return false
}


// isLocalPluginExplicitlySpecified 检查本地插件是否明确通过-local参数指定
func (b *BaseScanStrategy) isLocalPluginExplicitlySpecified(pluginName string) bool {
	// 只有通过-local参数明确指定的单个插件才能调用
	return common.LocalPlugin == pluginName
}

// isPluginApplicableToPortWithHost 检查插件是否适用于指定端口（带主机信息的智能Web服务检测）
func (b *BaseScanStrategy) isPluginApplicableToPortWithHost(pluginName string, targetHost string, targetPort int) bool {
	// 对于Web插件，使用统一的Web服务标记检查
	if b.isWebPlugin(pluginName) {
		// Web插件只对已标记的Web服务运行，消除硬编码端口判断
		return IsMarkedWebService(targetHost, targetPort)
	}
	
	pluginPorts := b.getPluginPorts(pluginName)
	
	// 无端口限制的插件适用于所有端口
	if len(pluginPorts) == 0 {
		return true
	}
	
	// 有端口限制的插件：检查端口匹配
	if targetPort > 0 {
		for _, port := range pluginPorts {
			if port == targetPort {
				return true
			}
		}
	}
	
	return false
}

// isPluginApplicableToPort 检查插件是否适用于指定端口（向后兼容，无主机信息）
func (b *BaseScanStrategy) isPluginApplicableToPort(pluginName string, targetPort int) bool {
	// 对于需要主机信息的检查，回退到端口检查
	return b.isPluginApplicableToPortWithHost(pluginName, "", targetPort)
}

// isPluginPassesFilterType 检查插件是否通过过滤器类型检查
func (b *BaseScanStrategy) isPluginPassesFilterType(pluginName string, isCustomMode bool) bool {
	// 自定义模式下强制运行所有明确指定的插件
	if isCustomMode {
		return true
	}

	// 应用过滤器类型检查
	switch b.filterType {
	case FilterLocal:
		// 本地扫描策略：只允许本地插件且必须通过-local参数明确指定
		if b.isLocalPlugin(pluginName) {
			return b.isLocalPluginExplicitlySpecified(pluginName)
		}
		return false
	case FilterService:
		// 服务扫描策略：排除本地插件
		return !b.isLocalPlugin(pluginName)
	case FilterWeb:
		// Web扫描策略：只允许Web插件
		return b.isWebPlugin(pluginName)
	default:
		// 无过滤器：本地插件需要明确指定，其他插件都允许
		if b.isLocalPlugin(pluginName) {
			return b.isLocalPluginExplicitlySpecified(pluginName)
		}
		return true
	}
}

// LogPluginInfo 输出插件信息（简化版，将被各Strategy重写）
func (b *BaseScanStrategy) LogPluginInfo() {
	// 基础实现：显示所有插件（无端口过滤）
	// 各个具体Strategy应该重写这个方法以提供更精确的显示
	allPlugins, isCustomMode := b.GetPlugins()

	var prefix string
	switch b.filterType {
	case FilterLocal:
		prefix = "本地插件"
	case FilterService:
		prefix = "服务插件"
	case FilterWeb:
		prefix = "Web插件"
	default:
		prefix = "插件"
	}

	if len(allPlugins) > 0 {
		if isCustomMode {
			common.LogBase(fmt.Sprintf("%s: 自定义指定 (%s)", prefix, strings.Join(allPlugins, ", ")))
		} else {
			common.LogBase(fmt.Sprintf("%s: %s", prefix, strings.Join(allPlugins, ", ")))
		}
	} else {
		common.LogBase(fmt.Sprintf("%s: 无可用插件", prefix))
	}
}

// LogPluginInfoWithPort 带端口信息的插件显示（供子类使用）
func (b *BaseScanStrategy) LogPluginInfoWithPort(targetHost string, targetPort int) {
	allPlugins, isCustomMode := b.GetPlugins()

	var prefix string
	switch b.filterType {
	case FilterLocal:
		prefix = "本地插件"
	case FilterService:
		prefix = "服务插件" 
	case FilterWeb:
		prefix = "Web插件"
	default:
		prefix = "插件"
	}

	// 过滤适用的插件
	var applicablePlugins []string
	for _, pluginName := range allPlugins {
		if b.pluginExists(pluginName) {
			if b.IsPluginApplicableByName(pluginName, targetHost, targetPort, isCustomMode) {
				applicablePlugins = append(applicablePlugins, pluginName)
			}
		}
	}

	if len(applicablePlugins) > 0 {
		if isCustomMode {
			common.LogBase(fmt.Sprintf("%s: 自定义指定 (%s)", prefix, strings.Join(applicablePlugins, ", ")))
		} else {
			common.LogBase(fmt.Sprintf("%s: %s", prefix, strings.Join(applicablePlugins, ", ")))
		}
	} else {
		common.LogBase(fmt.Sprintf("%s: 无可用插件", prefix))
	}
}

// ValidateConfiguration 验证扫描配置
func (b *BaseScanStrategy) ValidateConfiguration() error {
	return nil
}

// LogScanStart 输出扫描开始信息
func (b *BaseScanStrategy) LogScanStart() {
	switch b.filterType {
	case FilterLocal:
		common.LogBase("开始本地扫描")
	case FilterService:
		common.LogBase("开始服务扫描")
	case FilterWeb:
		common.LogBase("开始Web扫描")
	default:
		common.LogBase("开始扫描")
	}
}

// getPluginsByFilterType 根据过滤器类型获取插件列表
func (b *BaseScanStrategy) getPluginsByFilterType() []string {
	allPlugins := plugins.All()
	var filteredPlugins []string
	
	switch b.filterType {
	case FilterLocal:
		// 本地扫描策略：只返回本地插件
		for _, pluginName := range allPlugins {
			if b.isLocalPlugin(pluginName) {
				filteredPlugins = append(filteredPlugins, pluginName)
			}
		}
	case FilterService:
		// 服务扫描策略：排除本地插件和纯Web插件，保留服务插件
		for _, pluginName := range allPlugins {
			if !b.isLocalPlugin(pluginName) {
				filteredPlugins = append(filteredPlugins, pluginName)
			}
		}
	case FilterWeb:
		// Web扫描策略：只返回Web插件
		for _, pluginName := range allPlugins {
			if b.isWebPlugin(pluginName) {
				filteredPlugins = append(filteredPlugins, pluginName)
			}
		}
	default:
		// 无过滤器：返回所有插件
		filteredPlugins = allPlugins
	}
	
	return filteredPlugins
}

// parsePluginList 解析插件列表字符串
func parsePluginList(pluginStr string) []string {
	if pluginStr == "" {
		return []string{}
	}
	
	// 支持逗号分隔的插件列表
	plugins := strings.Split(pluginStr, ",")
	var result []string
	for _, plugin := range plugins {
		plugin = strings.TrimSpace(plugin)
		if plugin != "" {
			result = append(result, plugin)
		}
	}
	return result
}