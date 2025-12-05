package common

import (
	"time"

	"github.com/shadow1ng/fscan/common/config"
)

/*
config_struct.go - 配置结构体定义

取代全局变量的混乱，使用明确的配置对象。
数据所有权清晰：Config不可变，State可变但有保护。
*/

// =============================================================================
// Config - 不可变配置结构体
// =============================================================================

// Config 扫描器完整配置 - 初始化后只读，可安全共享
type Config struct {
	Scan        *ScanConfig
	Credentials *CredentialConfig
	Network     *NetworkConfig
	Output      *OutputConfig
	Advanced    *AdvancedConfig
}

// ScanConfig 扫描相关配置
type ScanConfig struct {
	Mode            string // 扫描模式
	ThreadNum       int    // 主线程数
	ModuleThreadNum int    // 模块线程数
	Timeout         time.Duration
	MaxRetries      int
	DisablePing     bool
	LocalMode       bool
	LocalPlugin     string
	AliveOnly       bool
	DisableBrute    bool
	PortSpray       bool
	NoSmartScan     bool
	SmartProbeIPs   []uint
	SmartProbePorts []int
}

// CredentialConfig 认证相关配置
type CredentialConfig struct {
	Username      string
	Password      string
	Domain        string
	Userdict      map[string][]string
	Passwords     []string
	UserPassPairs []config.CredentialPair
	SshKeyPath    string
}

// NetworkConfig 网络相关配置
type NetworkConfig struct {
	HttpProxy       string
	Socks5Proxy     string
	Iface           string
	Timeout         time.Duration
	WebTimeout      time.Duration
	MaxRedirects    int
	PacketRateLimit int64
	MaxPacketCount  int64
	ICMPRate        float64
}

// OutputConfig 输出相关配置
type OutputConfig struct {
	File            string
	Format          string
	DisableSave     bool
	NoColor         bool
	Silent          bool
	DisableProgress bool
	ShowProgress    bool
	LogLevel        string
	Language        string
}

// AdvancedConfig 高级功能配置
type AdvancedConfig struct {
	Shellcode              string
	LocalPluginsList       []string
	DnsLog                 bool
	ForwardShellActive     bool
	ReverseShellActive     bool
	Socks5ProxyActive      bool
	PersistenceTargetFile  string
	WinPEFile              string
	PortMap                map[int][]string
	DefaultMap             []string
}

// NewConfig 从全局变量创建配置对象（过渡期）
func NewConfig() *Config {
	return &Config{
		Scan: &ScanConfig{
			Mode:            ScanMode,
			ThreadNum:       ThreadNum,
			ModuleThreadNum: ModuleThreadNum,
			Timeout:         time.Duration(Timeout) * time.Second,
			MaxRetries:      MaxRetries,
			DisablePing:     DisablePing,
			LocalMode:       LocalMode,
			LocalPlugin:     LocalPlugin,
			AliveOnly:       AliveOnly,
			DisableBrute:    DisableBrute,
			PortSpray:       PortSpray,
			NoSmartScan:     NoSmartScan,
			SmartProbeIPs:   SmartProbeIPs,
			SmartProbePorts: SmartProbePorts,
		},
		Credentials: &CredentialConfig{
			Username:      Username,
			Password:      Password,
			Domain:        Domain,
			Userdict:      Userdict,
			Passwords:     Passwords,
			UserPassPairs: UserPassPairs,
			SshKeyPath:    SshKeyPath,
		},
		Network: &NetworkConfig{
			HttpProxy:       HttpProxy,
			Socks5Proxy:     Socks5Proxy,
			Iface:           Iface,
			Timeout:         time.Duration(Timeout) * time.Second,
			WebTimeout:      time.Duration(WebTimeout) * time.Second,
			MaxRedirects:    MaxRedirects,
			PacketRateLimit: PacketRateLimit,
			MaxPacketCount:  MaxPacketCount,
			ICMPRate:        ICMPRate,
		},
		Output: &OutputConfig{
			File:            Outputfile,
			Format:          OutputFormat,
			DisableSave:     DisableSave,
			NoColor:         NoColor,
			Silent:          Silent,
			DisableProgress: DisableProgress,
			ShowProgress:    ShowProgress,
			LogLevel:        LogLevel,
			Language:        Language,
		},
		Advanced: &AdvancedConfig{
			Shellcode:             Shellcode,
			LocalPluginsList:      LocalPluginsList,
			DnsLog:                DnsLog,
			ForwardShellActive:    ForwardShellActive,
			ReverseShellActive:    ReverseShellActive,
			Socks5ProxyActive:     Socks5ProxyActive,
			PersistenceTargetFile: PersistenceTargetFile,
			WinPEFile:             WinPEFile,
			PortMap:               PortMap,
			DefaultMap:            DefaultMap,
		},
	}
}

// SyncToGlobals 方法已删除 - 不再需要同步回全局变量
