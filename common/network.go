package common

import (
	"fmt"
	"net"
	"net/http"
	"time"
)

/*
network.go - 统一网络操作包装器

提供便捷的网络连接API，底层使用WrapperTcpWithTimeout等函数
自动处理发包限制检查、代理和统计。
*/

// SafeUDPDial 带发包控制的UDP连接
func SafeUDPDial(network, address string, timeout time.Duration) (net.Conn, error) {
	// 检查发包限制
	if canSend, reason := CanSendPacket(); !canSend {
		LogError(fmt.Sprintf("UDP连接 %s 受限: %s", address, reason))
		return nil, fmt.Errorf("发包受限: %s", reason)
	}

	// 建立UDP连接
	conn, err := net.DialTimeout(network, address, timeout)

	// 统计UDP包数量
	if err == nil {
		IncrementUDPPacketCount()
	}

	return conn, err
}

// SafeHTTPDo 带发包控制的HTTP请求
func SafeHTTPDo(client *http.Client, req *http.Request) (*http.Response, error) {
	// 检查发包限制
	if canSend, reason := CanSendPacket(); !canSend {
		LogError(fmt.Sprintf("HTTP请求 %s 受限: %s", req.URL.String(), reason))
		return nil, fmt.Errorf("发包受限: %s", reason)
	}

	// 执行HTTP请求
	resp, err := client.Do(req)

	// 统计TCP包数量 (HTTP本质上是TCP)
	if err != nil {
		IncrementTCPFailedPacketCount()
	} else {
		IncrementTCPSuccessPacketCount()
	}

	return resp, err
}

// SafeTCPDial TCP连接的便捷封装
// 直接调用WrapperTcpWithTimeout，自动处理发包限制、代理和统计
func SafeTCPDial(address string, timeout time.Duration) (net.Conn, error) {
	return WrapperTcpWithTimeout("tcp", address, timeout)
}
