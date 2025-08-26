package services

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// 插件接口定义 - 统一命名风格
type Plugin interface {
	Name() string
	GetPorts() []int
	Scan(ctx context.Context, info *common.HostInfo) *ScanResult
}

type ScanResult = plugins.Result  
type ExploitResult = plugins.ExploitResult
type Exploiter = plugins.Exploiter
type Credential = plugins.Credential

// RegisterPluginWithPorts 高效注册：直接传递端口信息，避免实例创建
func RegisterPluginWithPorts(name string, factory func() Plugin, ports []int) {
	plugins.RegisterWithPorts(name, func() plugins.Plugin {
		return &servicePluginAdapter{factory()}
	}, ports)
}


// GetAllPlugins 获取所有插件名称
func GetAllPlugins() []string {
	return plugins.All()
}

// 注意：GetPlugin函数已移除，因为它总是返回nil没有任何意义
// 如需获取插件实例，请直接使用 plugins.Get(name)

var GenerateCredentials = plugins.GenerateCredentials

// 适配器：将services插件转换为统一插件接口
type servicePluginAdapter struct {
	servicePlugin Plugin
}

func (a *servicePluginAdapter) Name() string {
	return a.servicePlugin.Name()
}

func (a *servicePluginAdapter) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	return a.servicePlugin.Scan(ctx, info)
}