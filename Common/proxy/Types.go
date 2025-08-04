package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

// ProxyType 代理类型
type ProxyType int

const (
	ProxyTypeNone ProxyType = iota
	ProxyTypeHTTP
	ProxyTypeHTTPS
	ProxyTypeSOCKS5
)

// String 返回代理类型的字符串表示
func (pt ProxyType) String() string {
	switch pt {
	case ProxyTypeNone:
		return "none"
	case ProxyTypeHTTP:
		return "http"
	case ProxyTypeHTTPS:
		return "https"
	case ProxyTypeSOCKS5:
		return "socks5"
	default:
		return "unknown"
	}
}

// ProxyConfig 代理配置
type ProxyConfig struct {
	Type         ProxyType     `json:"type"`
	Address      string        `json:"address"`
	Username     string        `json:"username,omitempty"`
	Password     string        `json:"password,omitempty"`
	Timeout      time.Duration `json:"timeout"`
	MaxRetries   int           `json:"max_retries"`
	KeepAlive    time.Duration `json:"keep_alive"`
	IdleTimeout  time.Duration `json:"idle_timeout"`
	MaxIdleConns int           `json:"max_idle_conns"`
}

// DefaultProxyConfig 返回默认代理配置
func DefaultProxyConfig() *ProxyConfig {
	return &ProxyConfig{
		Type:         ProxyTypeNone,
		Timeout:      30 * time.Second,
		MaxRetries:   3,
		KeepAlive:    30 * time.Second,
		IdleTimeout:  90 * time.Second,
		MaxIdleConns: 10,
	}
}

// Dialer 拨号器接口
type Dialer interface {
	Dial(network, address string) (net.Conn, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// TLSDialer TLS拨号器接口
type TLSDialer interface {
	Dialer
	DialTLS(network, address string, config *tls.Config) (net.Conn, error)
	DialTLSContext(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error)
}

// ProxyManager 代理管理器接口
type ProxyManager interface {
	GetDialer() (Dialer, error)
	GetTLSDialer() (TLSDialer, error)
	UpdateConfig(config *ProxyConfig) error
	Close() error
	Stats() *ProxyStats
}

// ProxyStats 代理统计信息
type ProxyStats struct {
	TotalConnections    int64         `json:"total_connections"`
	ActiveConnections   int64         `json:"active_connections"`
	FailedConnections   int64         `json:"failed_connections"`
	AverageConnectTime  time.Duration `json:"average_connect_time"`
	LastConnectTime     time.Time     `json:"last_connect_time"`
	LastError           string        `json:"last_error,omitempty"`
	ProxyType           string        `json:"proxy_type"`
	ProxyAddress        string        `json:"proxy_address"`
}

// ConnectionInfo 连接信息
type ConnectionInfo struct {
	ID           string        `json:"id"`
	RemoteAddr   string        `json:"remote_addr"`
	LocalAddr    string        `json:"local_addr"`
	ProxyAddr    string        `json:"proxy_addr,omitempty"`
	ConnectTime  time.Time     `json:"connect_time"`
	Duration     time.Duration `json:"duration"`
	BytesSent    int64         `json:"bytes_sent"`
	BytesRecv    int64         `json:"bytes_recv"`
	IsTLS        bool          `json:"is_tls"`
	Error        string        `json:"error,omitempty"`
}

// ProxyError 代理错误类型
type ProxyError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Code    int    `json:"code"`
	Cause   error  `json:"cause,omitempty"`
}

func (e *ProxyError) Error() string {
	if e.Cause != nil {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

// NewProxyError 创建代理错误
func NewProxyError(errType, message string, code int, cause error) *ProxyError {
	return &ProxyError{
		Type:    errType,
		Message: message,
		Code:    code,
		Cause:   cause,
	}
}

// 预定义错误类型
const (
	ErrTypeConfig     = "config_error"
	ErrTypeConnection = "connection_error"
	ErrTypeAuth       = "auth_error"
	ErrTypeTimeout    = "timeout_error"
	ErrTypeProtocol   = "protocol_error"
)