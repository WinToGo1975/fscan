package config

import (
	"sync"
	"time"

	"github.com/schollz/progressbar/v3"
)

// Version 版本信息
type Version struct {
	Major int    `json:"major"`
	Minor int    `json:"minor"`
	Patch int    `json:"patch"`
	Full  string `json:"full"`
}

// ApplicationConfig 应用程序配置
type ApplicationConfig struct {
	Version     Version               `json:"version"`
	ProgressBar *progressbar.ProgressBar `json:"-"`
	OutputMutex sync.Mutex           `json:"-"`
}

// ScanTargetConfig 扫描目标配置
type ScanTargetConfig struct {
	Ports        string   `json:"ports"`         // 要扫描的端口列表
	ExcludePorts string   `json:"exclude_ports"` // 要排除的端口列表
	ExcludeHosts string   `json:"exclude_hosts"` // 要排除的主机列表
	AddPorts     string   `json:"add_ports"`     // 额外添加的端口列表
	HostPort     []string `json:"host_port"`     // 主机:端口格式的目标列表
}

// CredentialConfig 认证凭据配置
type CredentialConfig struct {
	Username     string   `json:"username"`      // 用于认证的用户名
	Password     string   `json:"password"`      // 用于认证的密码
	AddUsers     string   `json:"add_users"`     // 额外添加的用户名列表
	AddPasswords string   `json:"add_passwords"` // 额外添加的密码列表
	Domain       string   `json:"domain"`        // Active Directory/SMB域名
	HashValue    string   `json:"hash_value"`    // 用于哈希认证的单个哈希值
	HashValues   []string `json:"hash_values"`   // 哈希值列表
	HashBytes    [][]byte `json:"-"`             // 二进制格式的哈希值列表
	HashFile     string   `json:"hash_file"`     // 包含哈希值的文件路径
	SshKeyPath   string   `json:"ssh_key_path"`  // SSH私钥文件路径
}

// ScanControlConfig 扫描控制配置
type ScanControlConfig struct {
	ScanMode          string `json:"scan_mode"`           // 扫描模式或指定的插件列表
	ThreadNum         int    `json:"thread_num"`          // 并发扫描线程数
	ModuleThreadNum   int    `json:"module_thread_num"`   // 模块内部线程数
	Timeout           int64  `json:"timeout"`             // 单个扫描操作超时时间(秒)
	GlobalTimeout     int64  `json:"global_timeout"`      // 整体扫描超时时间(秒)
	LiveTop           int    `json:"live_top"`            // 显示的存活主机排名数量
	DisablePing       bool   `json:"disable_ping"`        // 是否禁用主机存活性检测
	UsePing           bool   `json:"use_ping"`            // 是否使用ICMP Ping检测主机存活
	EnableFingerprint bool   `json:"enable_fingerprint"`  // 是否启用服务指纹识别
	LocalMode         bool   `json:"local_mode"`          // 是否启用本地信息收集模式
}

// InputFileConfig 输入文件配置
type InputFileConfig struct {
	HostsFile     string `json:"hosts_file"`     // 包含目标主机的文件路径
	UsersFile     string `json:"users_file"`     // 包含用户名列表的文件路径
	PasswordsFile string `json:"passwords_file"` // 包含密码列表的文件路径
	PortsFile     string `json:"ports_file"`     // 包含端口列表的文件路径
}

// WebScanConfig Web扫描配置
type WebScanConfig struct {
	TargetURL   string   `json:"target_url"`   // 单个目标URL
	URLsFile    string   `json:"urls_file"`    // 包含URL列表的文件路径
	URLs        []string `json:"urls"`         // 解析后的URL目标列表
	WebTimeout  int64    `json:"web_timeout"`  // Web请求超时时间(秒)
	HttpProxy   string   `json:"http_proxy"`   // HTTP代理地址
	Socks5Proxy string   `json:"socks5_proxy"` // SOCKS5代理地址
}

// VulnExploitConfig POC与漏洞利用配置
type VulnExploitConfig struct {
	// POC配置
	PocPath        string  `json:"poc_path"`         // POC脚本路径
	PocInfo        PocInfo `json:"poc_info"`         // POC详细信息结构
	DisablePocScan bool    `json:"disable_poc_scan"` // 是否禁用POC扫描

	// Redis利用
	RedisFile         string `json:"redis_file"`          // Redis利用目标文件
	RedisShell        string `json:"redis_shell"`         // Redis反弹Shell命令
	DisableRedis      bool   `json:"disable_redis"`       // 是否禁用Redis利用测试
	RedisWritePath    string `json:"redis_write_path"`    // Redis文件写入路径
	RedisWriteContent string `json:"redis_write_content"` // Redis文件写入内容
	RedisWriteFile    string `json:"redis_write_file"`    // Redis写入的源文件

	// 其他漏洞利用
	Shellcode string `json:"shellcode"` // 用于MS17010等漏洞利用的Shellcode
}

// BruteForceConfig 暴力破解控制配置
type BruteForceConfig struct {
	DisableBrute bool `json:"disable_brute"` // 是否禁用暴力破解模块
	MaxRetries   int  `json:"max_retries"`   // 连接失败最大重试次数
}

// DisplayConfig 输出与显示配置
type DisplayConfig struct {
	DisableSave   bool   `json:"disable_save"`    // 是否禁止保存扫描结果
	Silent        bool   `json:"silent"`          // 是否启用静默模式
	NoColor       bool   `json:"no_color"`        // 是否禁用彩色输出
	LogLevel      string `json:"log_level"`       // 日志输出级别
	ShowProgress  bool   `json:"show_progress"`   // 是否显示进度条
	ShowScanPlan  bool   `json:"show_scan_plan"`  // 是否显示扫描计划详情
	SlowLogOutput bool   `json:"slow_log_output"` // 是否启用慢速日志输出
	Language      string `json:"language"`        // 界面语言设置
}

// OutputConfig 输出配置
type OutputConfig struct {
	Outputfile   string `json:"output_file"`   // 输出文件路径
	OutputFormat string `json:"output_format"` // 输出格式
}

// NetworkConfig 网络配置
type NetworkConfig struct {
	UserAgent string `json:"user_agent"` // 用户代理字符串
	Accept    string `json:"accept"`     // Accept头部
	DnsLog    bool   `json:"dns_log"`    // 是否启用DNS日志
	PocNum    int    `json:"poc_num"`    // POC并发数
	PocFull   bool   `json:"poc_full"`   // 是否启用完整POC扫描
	Cookie    string `json:"cookie"`     // Cookie字符串
}

// PocInfo POC详细信息结构
type PocInfo struct {
	Target  string `json:"target"`
	PocName string `json:"poc_name"`
}

// Config 完整的配置结构
type Config struct {
	Application   *ApplicationConfig   `json:"application"`
	ScanTarget    *ScanTargetConfig    `json:"scan_target"`
	Credential    *CredentialConfig    `json:"credential"`
	ScanControl   *ScanControlConfig   `json:"scan_control"`
	InputFile     *InputFileConfig     `json:"input_file"`
	WebScan       *WebScanConfig       `json:"web_scan"`
	VulnExploit   *VulnExploitConfig   `json:"vuln_exploit"`
	BruteForce    *BruteForceConfig    `json:"brute_force"`
	Display       *DisplayConfig       `json:"display"`
	Output        *OutputConfig        `json:"output"`
	Network       *NetworkConfig       `json:"network"`
	LastUpdated   time.Time            `json:"last_updated"`
}

// NewConfig 创建默认配置
func NewConfig() *Config {
	return &Config{
		Application: &ApplicationConfig{
			Version: Version{
				Major: VersionMajor,
				Minor: VersionMinor,
				Patch: VersionPatch,
				Full:  VersionFull,
			},
		},
		ScanTarget:    &ScanTargetConfig{},
		Credential:    &CredentialConfig{},
		ScanControl:   &ScanControlConfig{},
		InputFile:     &InputFileConfig{},
		WebScan:       &WebScanConfig{},
		VulnExploit:   &VulnExploitConfig{},
		BruteForce:    &BruteForceConfig{},
		Display:       &DisplayConfig{},
		Output:        &OutputConfig{},
		Network:       &NetworkConfig{},
		LastUpdated:   time.Now(),
	}
}