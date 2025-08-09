package local

import (
	"context"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins/base"
)

// LocalConnector 本地信息收集连接器接口
type LocalConnector interface {
	// Connect 建立本地连接（实际上是初始化本地环境）
	Connect(ctx context.Context, info *common.HostInfo) (interface{}, error)
	
	// Close 关闭连接和清理资源
	Close(conn interface{}) error
	
	// GetSystemInfo 获取系统信息
	GetSystemInfo(conn interface{}) (map[string]string, error)
}

// LocalScanner 本地扫描器接口
type LocalScanner interface {
	base.Scanner
	
	// ScanLocal 执行本地扫描
	ScanLocal(ctx context.Context, info *common.HostInfo) (*base.ScanResult, error)
	
	// GetLocalData 获取本地数据
	GetLocalData(ctx context.Context) (map[string]interface{}, error)
}

// LocalExploiter 本地信息提取器接口
type LocalExploiter interface {
	base.Exploiter
	
	// ExtractData 提取本地数据
	ExtractData(ctx context.Context, info *common.HostInfo, data map[string]interface{}) (*base.ExploitResult, error)
}

// LocalPlugin 本地插件接口
type LocalPlugin interface {
	base.Plugin
	LocalScanner
	LocalExploiter
	
	// GetLocalConnector 获取本地连接器
	GetLocalConnector() LocalConnector
	
	// GetPlatformSupport 获取支持的平台
	GetPlatformSupport() []string
	
	// RequiresPrivileges 是否需要特殊权限
	RequiresPrivileges() bool
}