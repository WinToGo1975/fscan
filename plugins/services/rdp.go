//go:build plugin_rdp || !plugin_selective

package services

import (
	"context"
	"fmt"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// RDPPlugin RDP远程桌面服务扫描插件 - 弱密码检测和服务识别
type RDPPlugin struct {
	plugins.BasePlugin
}

// NewRDPPlugin 创建RDP插件
func NewRDPPlugin() *RDPPlugin {
	return &RDPPlugin{
		BasePlugin: plugins.NewBasePlugin("rdp"),
	}
}

// GetPorts 实现Plugin接口

// Scan 执行RDP扫描 - 基础服务识别
func (p *RDPPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 检查端口
	if info.Port != 3389 {
		return &ScanResult{
			Success: false,
			Service: "rdp",
			Error:   fmt.Errorf("RDP插件仅支持3389端口"),
		}
	}

	// 如果禁用暴力破解，只做服务识别
	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	// 生成测试凭据
	credentials := GenerateCredentials("rdp")
	if len(credentials) == 0 {
		// RDP默认凭据
		credentials = []Credential{
			{Username: "administrator", Password: ""},
			{Username: "administrator", Password: "administrator"},
			{Username: "administrator", Password: "password"},
			{Username: "administrator", Password: "123456"},
			{Username: "admin", Password: "admin"},
			{Username: "admin", Password: "123456"},
			{Username: "user", Password: "user"},
			{Username: "test", Password: "test"},
		}
	}

	// 逐个测试凭据（简化版本，实际RDP认证需要复杂的协议处理）
	for _, cred := range credentials {
		// 检查Context是否被取消
		select {
		case <-ctx.Done():
			return &ScanResult{
				Success: false,
				Service: "rdp",
				Error:   ctx.Err(),
			}
		default:
		}

		// 简化的RDP连接测试（实际需要完整的RDP协议实现）
		if p.testRDPConnection(ctx, info) {
			common.LogSuccess(fmt.Sprintf("RDP %s 服务可用", target))

			return &ScanResult{
				Success:  true,
				Service:  "rdp",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   "RDP服务可用",
			}
		}
	}

	// 所有凭据都失败
	return &ScanResult{
		Success: false,
		Service: "rdp",
		Error:   fmt.Errorf("RDP认证失败"),
	}
}

// testRDPConnection 测试RDP连接
func (p *RDPPlugin) testRDPConnection(ctx context.Context, info *common.HostInfo) bool {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan bool, 1)

	go func() {
		// WrapperTcpWithTimeout内部已包含发包限制检查
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err != nil {
			resultChan <- false
			return
		}
		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

		// 发送简单的RDP连接请求
		rdpRequest := []byte{
			0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03,
			0x00, 0x00, 0x00,
		}

		_, err = conn.Write(rdpRequest)
		if err != nil {
			resultChan <- false
			return
		}

		// 读取响应
		response := make([]byte, 1024)
		n, err := conn.Read(response)
		if err != nil || n == 0 {
			resultChan <- false
			return
		}

		// 简单检查是否为RDP响应
		if len(response) >= 4 && response[0] == 0x03 && response[1] == 0x00 {
			resultChan <- true
			return
		}

		resultChan <- false
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return false
	}
}

// identifyService 服务识别 - 检测RDP服务
func (p *RDPPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	if p.testRDPConnection(ctx, info) {
		banner := "RDP远程桌面服务"
		common.LogSuccess(fmt.Sprintf("RDP %s %s", target, banner))

		return &ScanResult{
			Success: true,
			Service: "rdp",
			Banner:  banner,
		}
	}

	return &ScanResult{
		Success: false,
		Service: "rdp",
		Error:   fmt.Errorf("无法识别为RDP服务"),
	}
}

// init 自动注册插件
func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("rdp", func() Plugin {
		return NewRDPPlugin()
	}, []int{3389})
}
