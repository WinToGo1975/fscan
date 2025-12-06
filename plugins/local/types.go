package local

import (
	"context"
	"os"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// Plugin 本地插件接口 - 不需要端口概念
type Plugin interface {
	Name() string
	Scan(ctx context.Context, info *common.HostInfo) *ScanResult
}

// ScanResult 扫描结果类型别名
type ScanResult = plugins.Result

// RegisterLocalPlugin 注册本地插件 - 自动标记local类型
func RegisterLocalPlugin(name string, creator func() Plugin) {
	plugins.RegisterWithTypes(name, func() plugins.Plugin {
		return creator()
	}, []int{}, []string{plugins.PluginTypeLocal})
}

// GetAllLocalPlugins 获取所有本地插件名称
func GetAllLocalPlugins() []string {
	return plugins.All()
}

// 注意：GetLocalPlugin函数已移除，因为它总是返回nil没有任何意义
// 如需获取插件实例，请直接使用 plugins.Get(name)

// GetSystemInfo 获取系统基本信息（保留的工具函数）
func GetSystemInfo() string {
	var info strings.Builder

	if hostname, err := os.Hostname(); err == nil {
		info.WriteString("Hostname: " + hostname + " ")
	}

	return strings.TrimSpace(info.String())
}
