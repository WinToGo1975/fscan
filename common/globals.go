package common

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
	"github.com/shadow1ng/fscan/common/config"
)

/*
globals.go - 全局配置变量

直接定义全局变量，消除base包的双重声明。
*/

// =============================================================================
// 核心数据结构 (从 types.go 合并)
// =============================================================================

// HostInfo 主机信息结构 - 最核心的数据结构
type HostInfo struct {
	Host string   // 主机地址
	Port int      // 端口号（单个端口）
	URL  string   // URL地址
	Info []string // 附加信息
}

// =============================================================================
// 默认配置常量
// =============================================================================

const (
	// DefaultThreadNum 默认线程数
	DefaultThreadNum = 600
	// DefaultTimeout 默认超时时间(秒)
	DefaultTimeout = 3
	// DefaultScanMode 默认扫描模式
	DefaultScanMode = "all"
	// DefaultLanguage 默认语言
	DefaultLanguage = "zh"
	// DefaultLogLevel 默认日志级别
	DefaultLogLevel = "base"
)

var (
	// =============================================================================
	// 核心扫描配置 - 已废弃，请使用 Config 对象
	// =============================================================================
	// DEPRECATED: 这些全局变量将在未来版本中删除，请使用 common.GetGlobalConfig()

	ScanMode        string = DefaultScanMode  // 扫描模式
	ThreadNum       int    = DefaultThreadNum // 主线程数
	ModuleThreadNum int    = 10               // 模块线程数（插件并发度）
	Timeout         int64  = DefaultTimeout   // 超时时间
	DisablePing     bool   = false            // 禁用ping
	LocalMode       bool   = false            // 本地模式
	LocalPlugin     string                    // 本地插件选择
	AliveOnly       bool                      // 仅存活检测
	DisableBrute    bool                      // 禁用暴力破解
	MaxRetries      int    = 3                // 最大重试次数
	PortSpray       bool   = true             // 端口喷洒模式（端口优先遍历，默认启用）
	NoSmartScan     bool   = false            // 禁用智能扫描（默认自动启用）
	SmartProbeIPs   []uint                    // 启发式扫描探测IP列表（默认1,254）
	SmartProbePorts []int                     // 启发式扫描探测端口列表（默认80,443,22）

	// =============================================================================
	// 认证相关配置
	// =============================================================================

	Username      string                  // 用户名
	Password      string                  // 密码
	Domain        string                  // 域
	Userdict      map[string][]string     // 用户字典
	Passwords     []string                // 密码列表
	UserPassPairs []config.CredentialPair // 精确的用户密码对

	// =============================================================================
	// 网络配置
	// =============================================================================

	HTTPProxy       string      // HTTP代理
	Socks5Proxy     string      // SOCKS5代理
	Iface           string      // 本地网卡IP地址（VPN场景）
	WebTimeout      int64  = 5  // Web超时时间
	MaxRedirects    int    = 10 // HTTP最大重定向次数
	PacketRateLimit int64  = 0  // 每分钟最大发包次数（0表示不限制）
	MaxPacketCount  int64  = 0  // 整个程序最大发包总数（0表示不限制）

	// ICMPRate ICMP 速率限制配置 - ICMP发包速率（相对于最大速率的比例，默认0.1）
	ICMPRate float64 = 0.1
	icmpLimiter  *ratelimit.Bucket
	icmpInitOnce sync.Once

	// =============================================================================
	// 文件路径
	// =============================================================================

	SSHKeyPath            string // SSH密钥路径
	PersistenceTargetFile string // Linux持久化目标文件
	WinPEFile             string // Windows PE文件

	// =============================================================================
	// 功能开关
	// =============================================================================

	NoColor         bool                     // 禁用颜色
	Silent          bool                     // 静默模式
	DisableSave     bool                     // 禁用保存
	DisableProgress bool                     // 禁用进度条
	Language        string = DefaultLanguage // 语言
	LogLevel        string = DefaultLogLevel // 日志级别

	// =============================================================================
	// 高级功能
	// =============================================================================

	Shellcode          string   // Shellcode
	LocalPluginsList   []string // 本地插件列表
	DNSLog             bool     // DNS日志
	ForwardShellActive bool     // 正向Shell状态
	ReverseShellActive bool     // 反向Shell状态
	Socks5ProxyActive  bool     // SOCKS5代理状态

	// =============================================================================
	// 端口和服务映射
	// =============================================================================

	PortMap    map[int][]string // 端口到服务映射
	DefaultMap []string         // 默认探测器映射

	// =============================================================================
	// 输出控制
	// =============================================================================

	Outputfile   string      = "result.txt" // 输出文件
	OutputFormat string      = "txt"        // 输出格式
	ShowProgress bool        = true         // 显示进度条
	StartTime    time.Time                  // 开始时间
	ProgressBar  interface{}                // 进度条实例
	OutputMutex  sync.Mutex                 // 输出互斥锁

	// =============================================================================
	// 计数器
	// =============================================================================

	End int64 // 结束计数器
	Num int64 // 数量计数器

	// PacketCount 网络包计数器 - 使用原子操作确保线程安全 - 总发包数量
	PacketCount int64
	TCPPacketCount         int64 // TCP包数量总计
	TCPSuccessPacketCount  int64 // TCP成功连接包数量
	TCPFailedPacketCount   int64 // TCP失败连接包数量
	UDPPacketCount         int64 // UDP包数量
	HTTPPacketCount        int64 // HTTP请求数量
	ResourceExhaustedCount int64 // 资源耗尽错误计数

	// PacketRateStartTime 发包频率控制变量 - 当前分钟的开始时间戳
	PacketRateStartTime int64
	PacketRateCurrentCount int64      // 当前分钟内的发包数量
	PacketRateMutex        sync.Mutex // 发包频率控制互斥锁

	// =============================================================================
	// 初始化控制
	// =============================================================================

	initOnce sync.Once // 确保初始化只执行一次
)

// InitGlobalConfig 初始化全局配置
func InitGlobalConfig() {
	initOnce.Do(func() {
		// 初始化时间
		if StartTime.IsZero() {
			StartTime = time.Now()
		}

		// 初始化映射和切片
		if Userdict == nil {
			Userdict = make(map[string][]string)
		}
		if PortMap == nil {
			PortMap = make(map[int][]string)
		}
		if DefaultMap == nil {
			DefaultMap = make([]string, 0)
		}
		if Passwords == nil {
			Passwords = make([]string, 0)
		}

		// 直接从config模块获取字典和映射 - 简化代码，去除过度工程
		Userdict = config.DefaultUserDict
		Passwords = config.DefaultPasswords
		PortMap = config.DefaultPortMap
		DefaultMap = config.DefaultProbeMap

		// 初始化启发式扫描默认值
		if SmartProbeIPs == nil {
			SmartProbeIPs = []uint{1, 254} // 默认探测每个C类网段的 .1 和 .254
		}
		if SmartProbePorts == nil {
			SmartProbePorts = []int{80, 443, 22} // 默认探测常见端口
		}
	})
}

// init 自动初始化
func init() {
	InitGlobalConfig()
}

// Pocinfo 使用config包中的PocInfo定义，避免重复
var Pocinfo config.PocInfo

const version = "2.1.0"

// 日志级别常量
const (
	LogLevelAll             = "all"
	LogLevelError           = "error"
	LogLevelBase            = "base"
	LogLevelInfo            = "info"
	LogLevelSuccess         = "success"
	LogLevelDebug           = "debug"
	LogLevelInfoSuccess     = "info,success"
	LogLevelBaseInfoSuccess = "base,info,success"
)

// LogWithProgress 已在progressmanager.go中定义，此处不重复

// =============================================================================
// 网络包计数器功能 - 已废弃，请使用 State 对象
// =============================================================================
// DEPRECATED: 这些函数将在未来版本中删除，请使用 common.GetGlobalState() 的方法

// IncrementPacketCount 增加总包计数（原子操作）
// DEPRECATED: 使用 state.IncrementPacketCount() 替代
func IncrementPacketCount() int64 {
	return GetGlobalState().IncrementPacketCount()
}

// IncrementTCPSuccessPacketCount 增加TCP成功连接包计数（原子操作）
// DEPRECATED: 使用 state.IncrementTCPSuccessPacketCount() 替代
func IncrementTCPSuccessPacketCount() int64 {
	return GetGlobalState().IncrementTCPSuccessPacketCount()
}

// IncrementTCPFailedPacketCount 增加TCP失败连接包计数（原子操作）
// DEPRECATED: 使用 state.IncrementTCPFailedPacketCount() 替代
func IncrementTCPFailedPacketCount() int64 {
	return GetGlobalState().IncrementTCPFailedPacketCount()
}

// IncrementUDPPacketCount 增加UDP包计数（原子操作）
// DEPRECATED: 使用 state.IncrementUDPPacketCount() 替代
func IncrementUDPPacketCount() int64 {
	return GetGlobalState().IncrementUDPPacketCount()
}

// IncrementHTTPPacketCount 增加HTTP包计数（原子操作）
// DEPRECATED: 使用 state.IncrementHTTPPacketCount() 替代
func IncrementHTTPPacketCount() int64 {
	return GetGlobalState().IncrementHTTPPacketCount()
}

// GetPacketCount 获取总包计数（原子操作）
// DEPRECATED: 使用 state.GetPacketCount() 替代
func GetPacketCount() int64 {
	return GetGlobalState().GetPacketCount()
}

// GetTCPPacketCount 获取TCP包计数（原子操作）
// DEPRECATED: 使用 state.GetTCPPacketCount() 替代
func GetTCPPacketCount() int64 {
	return GetGlobalState().GetTCPPacketCount()
}

// GetTCPSuccessPacketCount 获取TCP成功连接包计数（原子操作）
// DEPRECATED: 使用 state.GetTCPSuccessPacketCount() 替代
func GetTCPSuccessPacketCount() int64 {
	return GetGlobalState().GetTCPSuccessPacketCount()
}

// GetTCPFailedPacketCount 获取TCP失败连接包计数（原子操作）
// DEPRECATED: 使用 state.GetTCPFailedPacketCount() 替代
func GetTCPFailedPacketCount() int64 {
	return GetGlobalState().GetTCPFailedPacketCount()
}

// GetUDPPacketCount 获取UDP包计数（原子操作）
// DEPRECATED: 使用 state.GetUDPPacketCount() 替代
func GetUDPPacketCount() int64 {
	return GetGlobalState().GetUDPPacketCount()
}

// GetHTTPPacketCount 获取HTTP包计数（原子操作）
// DEPRECATED: 使用 state.GetHTTPPacketCount() 替代
func GetHTTPPacketCount() int64 {
	return GetGlobalState().GetHTTPPacketCount()
}

// ResetPacketCounters 重置所有包计数器（原子操作）
// DEPRECATED: 使用 state.ResetPacketCounters() 替代
func ResetPacketCounters() {
	GetGlobalState().ResetPacketCounters()
}

// IncrementResourceExhaustedCount 增加资源耗尽错误计数（原子操作）
// DEPRECATED: 使用 state.IncrementResourceExhaustedCount() 替代
func IncrementResourceExhaustedCount() {
	GetGlobalState().IncrementResourceExhaustedCount()
}

// GetResourceExhaustedCount 获取资源耗尽错误计数（原子操作）
// DEPRECATED: 使用 state.GetResourceExhaustedCount() 替代
func GetResourceExhaustedCount() int64 {
	return GetGlobalState().GetResourceExhaustedCount()
}

// =============================================================================
// 发包频率控制功能
// =============================================================================

// CanSendPacket 检查是否可以发包 - 同时检查频率限制和总数限制
// 返回值: (可以发包, 错误信息)
func CanSendPacket() (bool, string) {
	// 检查总数限制
	if MaxPacketCount > 0 {
		currentTotal := atomic.LoadInt64(&PacketCount)
		if currentTotal >= MaxPacketCount {
			return false, fmt.Sprintf("已达到最大发包数量限制: %d", MaxPacketCount)
		}
	}

	// 检查频率限制
	if PacketRateLimit > 0 {
		PacketRateMutex.Lock()
		defer PacketRateMutex.Unlock()

		currentTime := time.Now().Unix() / 60 // 当前分钟

		// 如果是新的分钟，重置计数器
		if PacketRateStartTime != currentTime {
			PacketRateStartTime = currentTime
			atomic.StoreInt64(&PacketRateCurrentCount, 0)
		}

		// 检查当前分钟的发包数是否超限
		currentCount := atomic.LoadInt64(&PacketRateCurrentCount)
		if currentCount >= PacketRateLimit {
			return false, fmt.Sprintf("已达到每分钟发包频率限制: %d", PacketRateLimit)
		}

		// 增加当前分钟的发包计数
		atomic.AddInt64(&PacketRateCurrentCount, 1)
	}

	return true, ""
}

// WaitForPacketLimit 等待直到可以发包 - 智能等待策略
func WaitForPacketLimit() error {
	maxWaitTime := 60 * time.Second // 最大等待1分钟
	startWait := time.Now()

	for {
		canSend, reason := CanSendPacket()
		if canSend {
			return nil
		}

		// 如果是总数限制，直接返回错误
		if MaxPacketCount > 0 && strings.Contains(reason, "最大发包数量") {
			return errors.New(reason)
		}

		// 如果等待超时，返回错误
		if time.Since(startWait) > maxWaitTime {
			return fmt.Errorf("等待发包权限超时: %s", reason)
		}

		// 短暂休眠后重试
		time.Sleep(100 * time.Millisecond)
	}
}

// =============================================================================
// ICMP 速率限制功能
// =============================================================================

// GetICMPLimiter 获取 ICMP 令牌桶限速器（延迟初始化）
func GetICMPLimiter() *ratelimit.Bucket {
	icmpInitOnce.Do(func() {
		// 参考 fscanx 实现：
		// MaxRate = 1MB/s，PacketSize = 70 bytes
		// PacketsPerSecond = MaxRate * ICMPRate / PacketSize
		const (
			maxRate    = 1.0 * 1024 * 1024 // 1MB/s 基准速率
			packetSize = 70                // ICMP 包平均大小
		)

		// 计算每秒允许的包数量
		adjustedRate := maxRate * ICMPRate
		packetsPerSecond := adjustedRate / float64(packetSize)

		// 计算填充间隔和桶容量
		bucketLimit := int64(packetsPerSecond)
		if bucketLimit < 1 {
			bucketLimit = 1 // 最小容量为1
		}

		packetTime := time.Second / time.Duration(packetsPerSecond)

		// 创建令牌桶：每隔 packetTime 填充 1 个令牌，桶容量为 bucketLimit
		icmpLimiter = ratelimit.NewBucketWithQuantum(
			packetTime,   // 填充间隔
			bucketLimit,  // 桶容量
			int64(1),     // 每次填充1个令牌
		)
	})
	return icmpLimiter
}

// =============================================================================
// 全局 Config 和 State 实例（新架构）
// =============================================================================

var (
	// GlobalConfig 全局配置实例（过渡期）
	// 未来将通过依赖注入传递，而不是使用全局变量
	GlobalConfig *Config

	// GlobalState 全局状态实例（过渡期）
	// 未来将通过依赖注入传递，而不是使用全局变量
	GlobalState *State

	globalInitOnce sync.Once
)

// InitGlobalConfigAndState 初始化全局配置和状态实例
func InitGlobalConfigAndState() {
	globalInitOnce.Do(func() {
		GlobalConfig = NewConfig()
		GlobalState = NewState()
	})
}

// GetGlobalConfig 获取全局配置实例（线程安全）
func GetGlobalConfig() *Config {
	if GlobalConfig == nil {
		InitGlobalConfigAndState()
	}
	return GlobalConfig
}

// GetGlobalState 获取全局状态实例（线程安全）
func GetGlobalState() *State {
	if GlobalState == nil {
		InitGlobalConfigAndState()
	}
	return GlobalState
}
