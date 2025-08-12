package core

import (
	"time"
)

// WebPortDetector Web端口检测器
type WebPortDetector struct {
	// 常见Web端口列表
	commonWebPorts map[int]bool
	// HTTP检测超时时间
	httpTimeout time.Duration
}

// NewWebPortDetector 创建Web端口检测器
func NewWebPortDetector() *WebPortDetector {
	// 定义常见Web端口
	commonPorts := map[int]bool{
		80:   true, // HTTP
		443:  true, // HTTPS
		8080: true, // HTTP alternate
		8443: true, // HTTPS alternate
		8000: true, // Development server
		8888: true, // Common dev port
		9000: true, // Common dev port
		9090: true, // Common dev port
		3000: true, // Node.js dev server
		4000: true, // Ruby dev server
		5000: true, // Python dev server
		8081: true, // HTTP alternate
		8082: true, // HTTP alternate
		8083: true, // HTTP alternate
		8084: true, // HTTP alternate
		8085: true, // HTTP alternate
		8086: true, // HTTP alternate
		8087: true, // HTTP alternate
		8088: true, // HTTP alternate
		8089: true, // HTTP alternate
	}

	return &WebPortDetector{
		commonWebPorts: commonPorts,
		httpTimeout:    2 * time.Second, // 2秒超时，快速检测
	}
}

// 已移除未使用的 IsWebService 方法

// IsCommonWebPort 检查是否为常见Web端口
func (w *WebPortDetector) IsCommonWebPort(port int) bool {
	return w.commonWebPorts[port]
}

// 已移除未使用的 detectHTTPService 方法

// 已移除未使用的 tryHTTPConnection 方法

// 已移除未使用的 GetCommonWebPorts 方法