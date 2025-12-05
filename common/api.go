package common

/*
common.go - 简化的统一入口

直接导出核心功能，移除base包依赖。
*/

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shadow1ng/fscan/common/logging"
	"github.com/shadow1ng/fscan/common/output"
	"github.com/shadow1ng/fscan/common/proxy"
)

// =============================================================================
// 核心类型导出 - 直接定义，不再通过base包
// =============================================================================

// 类型现已直接定义在types.go中：
// type HostInfo
// type ScanPlugin

// 插件类型常量现已直接定义在constants.go中：
// const PluginTypeWeb, PluginTypeLocal

// 插件管理器已统一到plugins包，移除此处的死代码以消除混淆

// =============================================================================
// 日志系统简化接口
// =============================================================================

var (
	globalLogger     *logging.Logger
	loggerMutex      sync.Mutex
	loggerInitialized uint32 // 原子标志：0=未初始化，1=已初始化
)

func getGlobalLogger() *logging.Logger {
	// 快速路径：无锁读取（如果已初始化）
	if atomic.LoadUint32(&loggerInitialized) == 1 {
		return globalLogger
	}

	// 慢速路径：加锁初始化
	loggerMutex.Lock()
	defer loggerMutex.Unlock()

	// 双重检查：可能其他goroutine已经初始化了
	if globalLogger == nil {
		level := getLogLevelFromString(LogLevel)
		config := &logging.LoggerConfig{
			Level:        level,
			EnableColor:  !NoColor,
			SlowOutput:   false,
			ShowProgress: ShowProgress,
			StartTime:    StartTime,
		}
		globalLogger = logging.NewLogger(config)
		// ProgressBar设置已简化
		globalLogger.SetOutputMutex(&OutputMutex)

		// 设置协调输出函数，使用LogWithProgress
		globalLogger.SetCoordinatedOutput(LogWithProgress)

		// 标记为已初始化（写屏障确保globalLogger写入完成）
		atomic.StoreUint32(&loggerInitialized, 1)
	}
	return globalLogger
}

func getLogLevelFromString(levelStr string) logging.LogLevel {
	switch levelStr {
	case "all", "ALL":
		return logging.LevelAll
	case "error", "ERROR":
		return logging.LevelError
	case "base", "BASE":
		return logging.LevelBase
	case "info", "INFO":
		return logging.LevelInfo
	case "success", "SUCCESS":
		return logging.LevelSuccess
	case "debug", "DEBUG":
		return logging.LevelDebug
	case "info,success":
		return logging.LevelInfoSuccess
	case "base,info,success", "BASE_INFO_SUCCESS":
		return logging.LevelBaseInfoSuccess
	default:
		return logging.LevelInfoSuccess
	}
}

// InitLogger 初始化日志系统
func InitLogger() {
	loggerMutex.Lock()
	globalLogger = nil
	atomic.StoreUint32(&loggerInitialized, 0) // 重置初始化标志
	loggerMutex.Unlock()
	getGlobalLogger().Initialize()
}

// LogDebug 输出调试日志
func LogDebug(msg string) { getGlobalLogger().Debug(msg) }

// LogBase 输出基础日志
func LogBase(msg string) { getGlobalLogger().Base(msg) }

// LogInfo 输出信息日志
func LogInfo(msg string) { getGlobalLogger().Info(msg) }

// LogSuccess 输出成功日志
func LogSuccess(result string) { getGlobalLogger().Success(result) }

// LogError 输出错误日志
func LogError(errMsg string) { getGlobalLogger().Error(errMsg) }

// =============================================================================
// 输出系统简化接口
// =============================================================================

// ResultOutput 全局输出管理器
var ResultOutput *output.Manager

// InitOutput 初始化输出系统
func InitOutput() error {
	// 用户通过-no flag禁用保存时，跳过文件初始化避免不必要的资源开销
	if DisableSave {
		return nil
	}

	if Outputfile == "" {
		return fmt.Errorf("output file not specified")
	}

	var format output.Format
	switch OutputFormat {
	case "txt":
		format = output.FormatTXT
	case "json":
		format = output.FormatJSON
	case "csv":
		format = output.FormatCSV
	default:
		return fmt.Errorf("invalid output format: %s", OutputFormat)
	}

	// 如果使用默认文件名但格式不是txt，自动修正扩展名
	if Outputfile == "result.txt" && OutputFormat != "txt" {
		Outputfile = "result." + OutputFormat
	}

	config := output.DefaultManagerConfig(Outputfile, format)
	manager, err := output.NewManager(config)
	if err != nil {
		return err
	}
	ResultOutput = manager
	return nil
}

// CloseOutput 关闭输出系统
func CloseOutput() error {
	if ResultOutput == nil {
		return nil
	}
	return ResultOutput.Close()
}

// SaveResult 保存扫描结果
func SaveResult(result *output.ScanResult) error {
	// 用户禁用保存或输出未初始化时，静默忽略
	if DisableSave || ResultOutput == nil {
		return nil
	}
	return ResultOutput.SaveResult(result)
}

// =============================================================================
// 网络连接辅助函数
// =============================================================================

// createProxyConfig 根据全局设置创建代理配置
func createProxyConfig(timeout time.Duration) *proxy.ProxyConfig {
	config := proxy.DefaultProxyConfig()
	config.Timeout = timeout
	config.LocalAddr = Iface // 设置本地网卡IP地址

	// 优先使用SOCKS5代理
	if Socks5Proxy != "" {
		config.Type = proxy.ProxyTypeSOCKS5

		// 统一处理SOCKS5 URL，去掉协议前缀并解析认证信息
		socks5URL := Socks5Proxy
		if !strings.HasPrefix(socks5URL, "socks5://") {
			// 如果没有协议前缀，添加它以便解析
			socks5URL = "socks5://" + socks5URL
		}

		// 解析完整URL
		if parsedURL, err := url.Parse(socks5URL); err == nil {
			// 提取纯地址（去掉协议前缀）
			config.Address = parsedURL.Host

			// 提取认证信息（如果有）
			if parsedURL.User != nil {
				config.Username = parsedURL.User.Username()
				if password, hasPassword := parsedURL.User.Password(); hasPassword {
					config.Password = password
				}
			}
		} else {
			// URL解析失败，回退到原始值（可能是裸地址）
			config.Address = Socks5Proxy
		}
		return config
	}

	// 其次使用HTTP代理
	if HTTPProxy != "" {
		// 确定代理类型（HTTP还是HTTPS）
		if strings.HasPrefix(HTTPProxy, "https://") {
			config.Type = proxy.ProxyTypeHTTPS
		} else {
			config.Type = proxy.ProxyTypeHTTP
		}

		// 解析HTTP代理地址和认证信息
		if parsedURL, err := url.Parse(HTTPProxy); err == nil {
			config.Address = parsedURL.Host
			if parsedURL.User != nil {
				config.Username = parsedURL.User.Username()
				if password, hasPassword := parsedURL.User.Password(); hasPassword {
					config.Password = password
				}
			}
		} else {
			// 如果解析失败，直接使用原始地址
			config.Address = HTTPProxy
		}
		return config
	}

	// 无代理配置，使用直连
	config.Type = proxy.ProxyTypeNone
	return config
}

// WrapperTcpWithTimeout TCP连接包装器，带超时
// 支持通过代理管理器进行SOCKS5和HTTP代理连接，并集成发包控制
//
//nolint:revive // 保持向后兼容性，避免破坏大量现有代码
func WrapperTcpWithTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	// 检查发包限制 - 在代理连接前进行控制
	if canSend, reason := CanSendPacket(); !canSend {
		LogError(fmt.Sprintf("TCP连接 %s 受限: %s", address, reason))
		return nil, fmt.Errorf("发包受限: %s", reason)
	}

	// 创建代理配置
	proxyConfig := createProxyConfig(timeout)

	// 创建代理管理器
	proxyManager := proxy.NewProxyManager(proxyConfig)
	defer func() { _ = proxyManager.Close() }() // 资源清理，Close错误可安全忽略

	// 获取拨号器
	dialer, err := proxyManager.GetDialer()
	if err != nil {
		LogError(fmt.Sprintf("创建代理拨号器失败: %v", err))
		// 统计失败包
		IncrementTCPFailedPacketCount()
		return nil, err
	}

	// 使用代理拨号器连接
	conn, err := dialer.DialContext(context.Background(), network, address)

	// 统计TCP包数量 - 无论是否使用代理都要计数
	if err != nil {
		IncrementTCPFailedPacketCount()
		// 记录连接失败信息
		if proxyConfig.Type == proxy.ProxyTypeNone {
			LogDebug(fmt.Sprintf("直连 %s 失败: %v", address, err))
		} else {
			LogDebug(fmt.Sprintf("代理连接 %s 失败(代理: %s): %v", address, proxyConfig.Address, err))
		}
		return nil, err
	}

	// 连接成功，统计成功包
	IncrementTCPSuccessPacketCount()

	// 记录连接成功信息
	if proxyConfig.Type != proxy.ProxyTypeNone {
		LogDebug(fmt.Sprintf("通过代理 %s 连接 %s 成功", proxyConfig.Address, address))
	}

	return conn, nil
}
