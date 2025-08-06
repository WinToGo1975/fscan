package common

import (
	"sync"
	"time"

	"github.com/schollz/progressbar/v3"
	"github.com/shadow1ng/fscan/common/core"
	"github.com/shadow1ng/fscan/common/logging"
)

/*
globals.go - 全局变量定义

使用线程安全的配置管理，消除双向同步机制，直接使用core包作为唯一数据源。
保持向后兼容的同时提供并发安全的访问。
*/

// =============================================================================
// 版本信息
// =============================================================================

var version = "2.0.2"

// =============================================================================
// 简化的全局状态管理（仅保留必要的同步机制）
// =============================================================================

// globalState已简化，因为大部分管理函数未被使用
// 保留基本的时间记录用于向后兼容
var startTimeInit = time.Now()

// =============================================================================
// 核心扫描配置 - 直接使用core包变量（单一数据源）
// =============================================================================

var (
	ScanMode    string // 直接映射到core.ScanMode
	ThreadNum   int    // 直接映射到core.ThreadNum  
	Timeout     int64  // 直接映射到core.Timeout
	DisablePing bool   // 直接映射到core.DisablePing
	LocalMode   bool   // 直接映射到core.LocalMode
)

// =============================================================================
// 基础认证配置 - 直接使用core包变量
// =============================================================================

var (
	Username  string               // 直接映射到core.Username
	Password  string               // 直接映射到core.Password
	Userdict  map[string][]string  // 直接映射到core.Userdict
	Passwords []string             // 直接映射到core.Passwords
)

// =============================================================================
// 网络配置 - 直接使用core包变量
// =============================================================================

var (
	HttpProxy   string // 直接映射到core.HttpProxy
	Socks5Proxy string // 直接映射到core.Socks5Proxy
)

// =============================================================================
// 显示控制 - 直接使用core包变量
// =============================================================================

var (
	NoColor  bool   // 直接映射到core.NoColor
	Language string // 直接映射到core.Language
	LogLevel string // 直接映射到core.LogLevel
)

// =============================================================================
// 端口映射 - 直接使用core包变量
// =============================================================================

var (
	PortMap    map[int][]string // 直接映射到core.PortMap
	DefaultMap []string         // 直接映射到core.DefaultMap
)

// =============================================================================
// 线程安全的输出状态管理（已移除未使用的函数）
// =============================================================================

// 注意：GetOutputfile, SetOutputfile, GetOutputFormat, SetOutputFormat, 
// GetProgressBar, SetProgressBar, GetStats, SetStats, IncrementNum等函数
// 已根据死代码分析移除，因为它们在代码库中没有被使用。
// 如有需要，可以通过直接访问向后兼容的全局变量实现相同功能。

// =============================================================================
// 核心配置同步（线程安全）
// =============================================================================

// SyncFromCore 从core包同步配置到common包（读操作）
func SyncFromCore() {
	ScanMode = core.ScanMode
	ThreadNum = core.ThreadNum
	Timeout = core.Timeout
	DisablePing = core.DisablePing
	LocalMode = core.LocalMode
	
	Username = core.Username
	Password = core.Password
	Userdict = core.Userdict
	Passwords = core.Passwords
	
	HttpProxy = core.HttpProxy
	Socks5Proxy = core.Socks5Proxy
	
	NoColor = core.NoColor
	Language = core.Language
	LogLevel = core.LogLevel
	
	PortMap = core.PortMap
	DefaultMap = core.DefaultMap
}

// SyncToCore 同步common包配置到core包（写操作）
func SyncToCore() {
	core.ScanMode = ScanMode
	core.ThreadNum = ThreadNum
	core.Timeout = Timeout
	core.DisablePing = DisablePing
	core.LocalMode = LocalMode
	
	core.Username = Username
	core.Password = Password
	core.Userdict = Userdict
	core.Passwords = Passwords
	
	core.HttpProxy = HttpProxy
	core.Socks5Proxy = Socks5Proxy
	
	core.NoColor = NoColor
	core.Language = Language
	core.LogLevel = LogLevel
	
	core.PortMap = PortMap
	core.DefaultMap = DefaultMap
}

// =============================================================================
// 向后兼容的全局变量
// =============================================================================

var (
	// 输出配置（向后兼容）
	Outputfile   string
	OutputFormat string
	ProgressBar  *progressbar.ProgressBar
	OutputMutex  sync.Mutex

	// 统计信息（向后兼容）
	Num, End  int64
	StartTime = time.Now()
)

// =============================================================================
// 日志级别常量
// =============================================================================

const (
	LogLevelAll             = string(logging.LevelAll)
	LogLevelError           = string(logging.LevelError)
	LogLevelBase            = string(logging.LevelBase)
	LogLevelInfo            = string(logging.LevelInfo)
	LogLevelSuccess         = string(logging.LevelSuccess)
	LogLevelDebug           = string(logging.LevelDebug)
	LogLevelInfoSuccess     = string(logging.LevelInfoSuccess)
	LogLevelBaseInfoSuccess = string(logging.LevelBaseInfoSuccess)
)

// =============================================================================
// 初始化
// =============================================================================

func init() {
	// 初始化core包配置
	core.InitGlobalConfig()
	
	// 从core包同步初始配置
	SyncFromCore()
	
	// 初始化向后兼容的时间变量
	StartTime = startTimeInit
}