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

func GetLocalPlugin(name string) Plugin {
	p := plugins.Get(name)
	if p == nil {
		return nil
	}
	// 这里需要反向适配，但为了简化，返回nil
	return nil
}

func GetAllLocalPlugins() []string {
	return plugins.All()
}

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