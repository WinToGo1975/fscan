package smb

import (
	"github.com/shadow1ng/fscan/plugins/adapters"
	"github.com/shadow1ng/fscan/plugins/base"
	LegacyPlugins "github.com/shadow1ng/fscan/plugins/legacy"
)

// NewSmbPlugin 创建SMB弱密码检测插件
func NewSmbPlugin() base.Plugin {
	// 插件元数据
	metadata := &base.PluginMetadata{
		Name:        "smb",
		Version:     "1.0.0",
		Author:      "fscan-team",
		Description: "SMB服务弱密码检测和共享枚举",
		Category:    "service",
		Ports:       []int{445, 139}, // SMB端口
		Protocols:   []string{"tcp"},
		Tags:        []string{"smb", "weak-password", "service", "brute-force"},
	}

	// 适配器选项
	options := &adapters.LegacyPluginOptions{
		CheckBruteFlag: true,  // SMB依赖暴力破解标志
		IsVulnPlugin:   false, // 这是服务检测插件，不是漏洞检测
		IsInfoPlugin:   true,  // 包含信息收集功能
		CustomPorts:    []int{445, 139}, // SMB端口
	}

	// 创建适配器，直接使用老版本的SmbScan函数
	return adapters.NewLegacyPlugin(metadata, LegacyPlugins.SmbScan, options)
}

// init 自动注册SMB插件
func init() {
	// 创建插件工厂
	metadata := &base.PluginMetadata{
		Name:        "smb",
		Version:     "1.0.0",
		Author:      "fscan-team",
		Description: "SMB服务弱密码检测和共享枚举",
		Category:    "service",
		Ports:       []int{445, 139},
		Protocols:   []string{"tcp"},
		Tags:        []string{"smb", "weak-password", "service", "brute-force"},
	}

	factory := base.NewSimplePluginFactory(metadata, func() base.Plugin {
		return NewSmbPlugin()
	})

	base.GlobalPluginRegistry.Register("smb", factory)
}