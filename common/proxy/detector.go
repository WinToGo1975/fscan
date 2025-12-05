package proxy

import (
	"net"
	"sync/atomic"
	"time"
)

var (
	// proxyEnabled 标记是否启用了代理（全局状态）
	proxyEnabled atomic.Bool

	// socks5Standard 标记是否为标准的SOCKS5代理
	socks5Standard atomic.Bool

	// proxyInitialized 标记代理是否已初始化
	proxyInitialized atomic.Bool
)

// SetProxyEnabled 设置代理启用状态
func SetProxyEnabled(enabled bool) {
	proxyEnabled.Store(enabled)
}

// IsProxyEnabled 检查是否启用了代理
func IsProxyEnabled() bool {
	return proxyEnabled.Load()
}

// SetSOCKS5Standard 设置SOCKS5是否标准
func SetSOCKS5Standard(standard bool) {
	socks5Standard.Store(standard)
}

// IsSOCKS5Standard 检查SOCKS5是否标准
func IsSOCKS5Standard() bool {
	return socks5Standard.Load()
}

// SetProxyInitialized 设置代理初始化状态
func SetProxyInitialized(initialized bool) {
	proxyInitialized.Store(initialized)
}

// IsProxyInitialized 检查代理是否已初始化
func IsProxyInitialized() bool {
	return proxyInitialized.Load()
}

// ProbeSOCKS5Standard 探测SOCKS5代理是否标准
// 通过发送HTTP探针验证端口是否真正开放
func ProbeSOCKS5Standard(conn net.Conn, timeout time.Duration) bool {
	if conn == nil {
		return false
	}

	// HTTP探针
	httpProbe := []byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")

	// 设置超时
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 发送探针
	_, err := conn.Write(httpProbe)
	if err != nil {
		return false
	}

	// 尝试读取响应
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}

	// 有响应说明端口真正开放
	return n > 0
}

// ShouldProbePort 判断是否需要探测端口
// 在非标准SOCKS5 + 未初始化时需要探测
func ShouldProbePort() bool {
	return IsProxyEnabled() &&
		!IsSOCKS5Standard() &&
		!IsProxyInitialized()
}

// ShouldDisableICMP 判断是否应该禁用ICMP
// 代理模式下自动禁用ICMP扫描
func ShouldDisableICMP() bool {
	return IsProxyEnabled()
}

// AutoConfigureProxy 自动配置代理相关行为
// 根据代理类型和状态自动调整扫描策略
func AutoConfigureProxy(config *ProxyConfig) {
	if config == nil || config.Type == ProxyTypeNone {
		SetProxyEnabled(false)
		SetSOCKS5Standard(false)
		SetProxyInitialized(false)
		return
	}

	// 启用代理标记
	SetProxyEnabled(true)

	// SOCKS5代理默认假设非标准（后续可以动态探测）
	if config.Type == ProxyTypeSOCKS5 {
		SetSOCKS5Standard(false)
	}

	// HTTP/HTTPS代理视为标准
	if config.Type == ProxyTypeHTTP || config.Type == ProxyTypeHTTPS {
		SetSOCKS5Standard(true)
	}
}
