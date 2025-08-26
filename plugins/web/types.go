package web

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// 向后兼容的类型别名
type WebPlugin interface {
	GetName() string
	GetPorts() []int
	Scan(ctx context.Context, info *common.HostInfo) *WebScanResult
}

type WebScanResult = plugins.Result

// 向后兼容的函数
func RegisterWebPlugin(name string, creator func() WebPlugin) {
	plugins.Register(name, func() plugins.Plugin {
		return &webPluginAdapter{creator()}
	})
}

func GetAllWebPlugins() []string {
	return plugins.All()
}

// 适配器：将Web插件转换为统一插件接口
type webPluginAdapter struct {
	webPlugin WebPlugin
}

func (a *webPluginAdapter) Name() string {
	return a.webPlugin.GetName()
}

func (a *webPluginAdapter) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	return a.webPlugin.Scan(ctx, info)
}