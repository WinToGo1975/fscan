package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// httpDialer HTTP代理拨号器
type httpDialer struct {
	config   *ProxyConfig
	stats    *ProxyStats
	baseDial *net.Dialer
}

func (h *httpDialer) Dial(network, address string) (net.Conn, error) {
	return h.DialContext(context.Background(), network, address)
}

func (h *httpDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	start := time.Now()
	atomic.AddInt64(&h.stats.TotalConnections, 1)
	
	// 连接到HTTP代理服务器
	proxyConn, err := h.baseDial.DialContext(ctx, "tcp", h.config.Address)
	if err != nil {
		atomic.AddInt64(&h.stats.FailedConnections, 1)
		h.stats.LastError = err.Error()
		return nil, NewProxyError(ErrTypeConnection, "连接HTTP代理服务器失败", 4001, err)
	}
	
	// 发送CONNECT请求
	if err := h.sendConnectRequest(proxyConn, address); err != nil {
		proxyConn.Close()
		atomic.AddInt64(&h.stats.FailedConnections, 1)
		h.stats.LastError = err.Error()
		return nil, err
	}
	
	duration := time.Since(start)
	h.stats.LastConnectTime = start
	atomic.AddInt64(&h.stats.ActiveConnections, 1)
	h.updateAverageConnectTime(duration)
	
	return &trackedConn{
		Conn:  proxyConn,
		stats: h.stats,
	}, nil
}

// sendConnectRequest 发送HTTP CONNECT请求
func (h *httpDialer) sendConnectRequest(conn net.Conn, address string) error {
	// 构建CONNECT请求
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address)
	
	// 添加认证头
	if h.config.Username != "" {
		auth := base64.StdEncoding.EncodeToString(
			[]byte(h.config.Username + ":" + h.config.Password))
		req += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}
	
	req += "\r\n"
	
	// 设置写超时
	if err := conn.SetWriteDeadline(time.Now().Add(h.config.Timeout)); err != nil {
		return NewProxyError(ErrTypeTimeout, "设置写超时失败", 4002, err)
	}
	
	// 发送请求
	if _, err := conn.Write([]byte(req)); err != nil {
		return NewProxyError(ErrTypeConnection, "发送CONNECT请求失败", 4003, err)
	}
	
	// 设置读超时
	if err := conn.SetReadDeadline(time.Now().Add(h.config.Timeout)); err != nil {
		return NewProxyError(ErrTypeTimeout, "设置读超时失败", 4004, err)
	}
	
	// 读取响应
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return NewProxyError(ErrTypeProtocol, "读取HTTP响应失败", 4005, err)
	}
	defer resp.Body.Close()
	
	// 检查响应状态
	if resp.StatusCode != 200 {
		return NewProxyError(ErrTypeAuth, 
			fmt.Sprintf("HTTP代理连接失败，状态码: %d", resp.StatusCode), 4006, nil)
	}
	
	// 清除deadline
	conn.SetDeadline(time.Time{})
	
	return nil
}

// updateAverageConnectTime 更新平均连接时间
func (h *httpDialer) updateAverageConnectTime(duration time.Duration) {
	// 简单的移动平均
	if h.stats.AverageConnectTime == 0 {
		h.stats.AverageConnectTime = duration
	} else {
		h.stats.AverageConnectTime = (h.stats.AverageConnectTime + duration) / 2
	}
}