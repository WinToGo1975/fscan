//go:build plugin_smbghost || !plugin_selective

package services

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// SmbGhostPlugin CVE-2020-0796 SMB Ghost漏洞检测插件
type SmbGhostPlugin struct {
	plugins.BasePlugin
}

// SMB Ghost 检测数据包
const smbGhostPacket = "\x00" + // session
	"\x00\x00\xc0" + // length

	"\xfeSMB@\x00" + // protocol

	//[MS-SMB2]: SMB2 NEGOTIATE Request
	//https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-8b10-0c3944f52fc5

	"\x00\x00" +
	"\x00\x00" +
	"\x00\x00" +
	"\x00\x00" +
	"\x1f\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +

	// [MS-SMB2]: SMB2 NEGOTIATE_CONTEXT
	// https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/15332256-522e-4a53-8cd7-0bd17678a2f7

	"$\x00" +
	"\x08\x00" +
	"\x01\x00" +
	"\x00\x00" +
	"\x7f\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"x\x00" +
	"\x00\x00" +
	"\x02\x00" +
	"\x00\x00" +
	"\x02\x02" +
	"\x10\x02" +
	"\x22\x02" +
	"$\x02" +
	"\x00\x03" +
	"\x02\x03" +
	"\x10\x03" +
	"\x11\x03" +
	"\x00\x00\x00\x00" +

	// [MS-SMB2]: SMB2_PREAUTH_INTEGRITY_CAPABILITIES
	// https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5a07bd66-4734-4af8-abcf-5a44ff7ee0e5

	"\x01\x00" +
	"&\x00" +
	"\x00\x00\x00\x00" +
	"\x01\x00" +
	"\x20\x00" +
	"\x01\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00\x00\x00" +
	"\x00\x00" +

	// [MS-SMB2]: SMB2_COMPRESSION_CAPABILITIES
	// https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/78e0c942-ab41-472b-b117-4a95ebe88271

	"\x03\x00" +
	"\x0e\x00" +
	"\x00\x00\x00\x00" +
	"\x01\x00" + //CompressionAlgorithmCount
	"\x00\x00" +
	"\x01\x00\x00\x00" +
	"\x01\x00" + //LZNT1
	"\x00\x00" +
	"\x00\x00\x00\x00"

// NewSmbGhostPlugin 创建SMB Ghost插件
func NewSmbGhostPlugin() *SmbGhostPlugin {
	return &SmbGhostPlugin{
		BasePlugin: plugins.NewBasePlugin("smbghost"),
	}
}

// GetPorts 实现Plugin接口

// Scan 执行SMB Ghost漏洞检测
func (p *SmbGhostPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 检查端口
	if info.Port != 445 {
		return &ScanResult{
			Success: false,
			Service: "smbghost",
			Error:   fmt.Errorf("SMB Ghost插件仅支持445端口"),
		}
	}

	// 执行漏洞检测
	vulnerable, err := p.detectVulnerability(ctx, info)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "smbghost",
			Error:   fmt.Errorf("检测失败: %w", err),
		}
	}

	if vulnerable {
		common.LogSuccess(fmt.Sprintf("SMB Ghost %s CVE-2020-0796 漏洞存在", target))
		return &ScanResult{
			Success: true,
			Service: "smbghost",
			Banner:  "CVE-2020-0796 SMB Ghost漏洞",
		}
	}

	return &ScanResult{
		Success: false,
		Service: "smbghost",
		Error:   fmt.Errorf("未发现CVE-2020-0796漏洞"),
	}
}

// detectVulnerability 检测SMB Ghost漏洞
func (p *SmbGhostPlugin) detectVulnerability(ctx context.Context, info *common.HostInfo) (bool, error) {
	addr := fmt.Sprintf("%s:445", info.Host)

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	type result struct {
		vulnerable bool
		err        error
	}
	resultChan := make(chan result, 1)

	go func() {
		timeout := time.Duration(common.Timeout) * time.Second

		// WrapperTcpWithTimeout内部已包含发包限制检查和TCP包计数
		conn, err := common.WrapperTcpWithTimeout("tcp", addr, timeout)
		if err != nil {
			resultChan <- result{false, fmt.Errorf("连接失败: %w", err)}
			return
		}
		defer func() { _ = conn.Close() }()

		// 设置连接超时
		if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			resultChan <- result{false, fmt.Errorf("设置超时失败: %w", err)}
			return
		}

		// 发送SMB Ghost检测数据包
		if _, err = conn.Write([]byte(smbGhostPacket)); err != nil {
			resultChan <- result{false, fmt.Errorf("发送数据包失败: %w", err)}
			return
		}

		// 读取响应
		buff := make([]byte, 1024)
		n, err := conn.Read(buff)
		if err != nil || n == 0 {
			resultChan <- result{false, fmt.Errorf("读取响应失败: %w", err)}
			return
		}

		// 分析响应，检测CVE-2020-0796特征
		// 检查条件：
		// 1. 响应包含"Public"字符串
		// 2. 响应长度大于等于76字节
		// 3. 特征字节匹配 (0x11,0x03) 和 (0x02,0x00)
		if bytes.Contains(buff[:n], []byte("Public")) &&
			len(buff[:n]) >= 76 &&
			bytes.Equal(buff[72:74], []byte{0x11, 0x03}) &&
			bytes.Equal(buff[74:76], []byte{0x02, 0x00}) {
			resultChan <- result{true, nil}
			return
		}

		resultChan <- result{false, nil}
	}()

	// 等待结果或 ctx 取消
	select {
	case res := <-resultChan:
		return res.vulnerable, res.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// init 自动注册插件
func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("smbghost", func() Plugin {
		return NewSmbGhostPlugin()
	}, []int{445})
}
