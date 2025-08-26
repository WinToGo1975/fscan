package services

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// 保持旧接口定义不变
type Plugin interface {
	GetName() string
	GetPorts() []int
	Scan(ctx context.Context, info *common.HostInfo) *ScanResult
}

type ScanResult = plugins.Result  
type ExploitResult = plugins.ExploitResult
type Exploiter = plugins.Exploiter
type Credential = plugins.Credential

// 注册函数：适配旧插件到新系统
func RegisterPlugin(name string, factory func() Plugin) {
	// 获取插件端口信息
	plugin := factory()
	ports := plugin.GetPorts()
	
	plugins.RegisterWithPorts(name, func() plugins.Plugin {
		return &servicePluginAdapter{factory()}
	}, ports)
}

// 获取函数
func GetPlugin(name string) Plugin {
	p := plugins.Get(name)
	if p == nil {
		return nil
	}
	// 为简化实现，这里不做反向适配
	return nil
}

func GetAllPlugins() []string {
	return plugins.All()
}

var GenerateCredentials = plugins.GenerateCredentials

// 适配器：将services插件转换为统一插件接口
type servicePluginAdapter struct {
	servicePlugin Plugin
}

func (a *servicePluginAdapter) Name() string {
	return a.servicePlugin.GetName()
}

func (a *servicePluginAdapter) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	return a.servicePlugin.Scan(ctx, info)
}