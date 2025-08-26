package local

import (
	"context"
	"os"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// 向后兼容的类型别名
type Plugin interface {
	GetName() string
	GetPorts() []int
	Scan(ctx context.Context, info *common.HostInfo) *ScanResult
}

type ScanResult = plugins.Result

// 向后兼容的函数
func RegisterLocalPlugin(name string, creator func() Plugin) {
	plugins.Register(name, func() plugins.Plugin {
		localPlugin := creator()
		return &localPluginAdapter{localPlugin}
	})
}

// GetAllLocalPlugins 获取所有本地插件名称
func GetAllLocalPlugins() []string {
	return plugins.All()
}

// 注意：GetLocalPlugin函数已移除，因为它总是返回nil没有任何意义
// 如需获取插件实例，请直接使用 plugins.Get(name)

// 适配器：将Local插件转换为统一插件接口
type localPluginAdapter struct {
	localPlugin Plugin
}

func (a *localPluginAdapter) Name() string {
	return a.localPlugin.GetName()
}

func (a *localPluginAdapter) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	return a.localPlugin.Scan(ctx, info)
}

// 保留的工具函数
func GetSystemInfo() string {
	var info strings.Builder
	
	if hostname, err := os.Hostname(); err == nil {
		info.WriteString("Hostname: " + hostname + " ")
	}
	
	return strings.TrimSpace(info.String())
}