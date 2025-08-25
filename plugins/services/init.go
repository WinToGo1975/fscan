package services

// 从父目录导入插件基础类型
import (
	"github.com/shadow1ng/fscan/plugins"
)

// 类型别名，让services包中的插件可以直接使用这些类型
type (
	Plugin        = plugins.Plugin
	Exploiter     = plugins.Exploiter
	ScanResult    = plugins.ScanResult
	ExploitResult = plugins.ExploitResult
	Credential    = plugins.Credential
)

// 导出函数，让services包中的插件可以调用
var (
	RegisterPlugin      = plugins.RegisterPlugin
	GetPlugin          = plugins.GetPlugin
	GetAllPlugins      = plugins.GetAllPlugins
	GenerateCredentials = plugins.GenerateCredentials
)