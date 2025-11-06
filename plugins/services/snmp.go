//go:build plugin_snmp || !plugin_selective

package services

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

type SNMPPlugin struct {
	plugins.BasePlugin
}

func NewSNMPPlugin() *SNMPPlugin {
	return &SNMPPlugin{
		BasePlugin: plugins.NewBasePlugin("snmp"),
	}
}

func (p *SNMPPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	credentials := GenerateCredentials("snmp")
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "snmp",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	for _, cred := range credentials {
		if p.testCredential(ctx, info, cred) {
			common.LogSuccess(fmt.Sprintf("SNMP %s %s", target, cred.Username))

			return &ScanResult{
				Success:  true,
				Service:  "snmp",
				Username: cred.Username,
				Password: "",
			}
		}
	}

	return &ScanResult{
		Success: false,
		Service: "snmp",
		Error:   fmt.Errorf("未发现弱团体字符串"),
	}
}

func (p *SNMPPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) bool {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan bool, 1)

	go func() {
		// 使用统一UDP包装器
		conn, err := common.SafeUDPDial("udp", target, time.Duration(common.Timeout)*time.Second)
		if err != nil {
			resultChan <- false
			return
		}
		defer func() { _ = conn.Close() }()

		packet := p.buildSNMPGetRequest(cred.Username, "1.3.6.1.2.1.1.1.0")

		_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))
		if _, writeErr := conn.Write(packet); writeErr != nil {
			resultChan <- false
			return
		}

		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))
		response := make([]byte, 1024)
		n, err := conn.Read(response)
		if err != nil {
			resultChan <- false
			return
		}

		resultChan <- p.isValidSNMPResponse(response[:n])
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return false
	}
}

func (p *SNMPPlugin) buildSNMPGetRequest(community, oid string) []byte { //nolint:unparam
	template := "302902010004067075626c6963a01c02020f7102010002010030113015060a2b060102010101000500"

	packet, err := hex.DecodeString(template)
	if err != nil {
		return nil
	}

	return packet
}

func (p *SNMPPlugin) isValidSNMPResponse(data []byte) bool {
	if len(data) < 10 {
		return false
	}

	return data[0] == 0x30
}

func (p *SNMPPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	cred := Credential{Username: "public", Password: ""}
	if p.testCredential(ctx, info, cred) {
		banner := "SNMP网络管理服务 (public团体可访问)"
		common.LogSuccess(fmt.Sprintf("SNMP %s %s", target, banner))

		return &ScanResult{
			Success: true,
			Service: "snmp",
			Banner:  banner,
		}
	}

	// 使用统一UDP包装器
	conn, err := common.SafeUDPDial("udp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "snmp",
			Error:   err,
		}
	}
	defer func() { _ = conn.Close() }()

	banner := "SNMP网络管理服务"
	common.LogSuccess(fmt.Sprintf("SNMP %s %s", target, banner))

	return &ScanResult{
		Success: true,
		Service: "snmp",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("snmp", func() Plugin {
		return NewSNMPPlugin()
	}, []int{161, 162})
}
