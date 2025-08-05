package Common

/*
Variables.go - 核心全局变量

只保留最核心的10-15个变量，其他变量直接内联到使用点或移除。
*/

import "github.com/shadow1ng/fscan/Common/config"

// 核心扫描配置 (保留最关键的)
var (
	ScanMode    string // 扫描模式
	ThreadNum   int    // 线程数
	Timeout     int64  // 超时时间
	DisablePing bool   // 禁用ping
	LocalMode   bool   // 本地模式
)

// 基础认证配置 (合并最常用的)
var (
	Username string   // 用户名
	Password string   // 密码
	Userdict map[string][]string // 用户字典
	Passwords []string // 密码列表
)

// 网络配置 
var (
	HttpProxy   string // HTTP代理
	Socks5Proxy string // SOCKS5代理
)

// 显示控制
var (
	NoColor  bool   // 禁用颜色
	Language string // 语言
	LogLevel string // 日志级别
)

// 端口映射 (核心功能)
var (
	PortMap    map[int][]string
	DefaultMap []string
)

// 初始化函数
func init() {
	// 设置默认值
	ScanMode = "all"
	ThreadNum = 600
	Timeout = 3
	LogLevel = LogLevelBaseInfoSuccess
	Language = "zh"
	
	// 初始化映射和切片
	Userdict = make(map[string][]string)
	PortMap = make(map[int][]string)
	DefaultMap = make([]string, 0)
	
	// 从config模块获取字典和映射
	if serviceDict := config.GetGlobalServiceDict(); serviceDict != nil {
		Userdict = serviceDict.GetAllUserDicts()
		Passwords = serviceDict.GetPasswords()
	}
	
	if probeMapping := config.GetGlobalProbeMapping(); probeMapping != nil {
		PortMap = probeMapping.GetAllPortMappings()
		DefaultMap = probeMapping.GetDefaultProbes()
	}
}