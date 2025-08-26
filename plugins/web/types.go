package web

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// Web插件接口 - 使用智能HTTP检测，不需要预定义端口
type WebPlugin interface {
	Name() string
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
	return a.webPlugin.Name()
}

func (a *webPluginAdapter) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	return a.webPlugin.Scan(ctx, info)
}