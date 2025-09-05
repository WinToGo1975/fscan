package services

import (
	"context"
	"fmt"
	"time"

	ftplib "github.com/jlaffaye/ftp"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

type FTPPlugin struct {
	plugins.BasePlugin
}

func NewFTPPlugin() *FTPPlugin {
	return &FTPPlugin{
		BasePlugin: plugins.NewBasePlugin("ftp"),
	}
}



func (p *FTPPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	if common.DisableBrute {
		return p.identifyService(info)
	}

	credentials := GenerateCredentials("ftp")
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "ftp",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


func (p *FTPPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *ftplib.ServerConn {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("FTP连接 %s 受限: %s", target, reason))
		return nil
	}

	conn, err := ftplib.DialTimeout(target, timeout)
	if err == nil {
		// 计数成功连接
		common.IncrementTCPSuccessPacketCount()
	} else {
		// 计数失败连接  
		common.IncrementTCPFailedPacketCount()
	}
	if err != nil {
		return nil
	}

	err = conn.Login(cred.Username, cred.Password)
	if err != nil {
		conn.Quit()
		return nil
	}

	return conn
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *FTPPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 10  // 默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	// 创建工作协程池
	credChan := make(chan Credential, len(credentials))
	resultChan := make(chan *ScanResult, concurrency)
	
	// 发送所有凭据到通道
	for _, cred := range credentials {
		credChan <- cred
	}
	close(credChan)

	// 启动worker协程
	for i := 0; i < concurrency; i++ {
		go func() {
			for cred := range credChan {
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					resultChan <- &ScanResult{
						Success: false,
						Service: "ftp", 
						Error:   ctx.Err(),
					}
					return
				default:
				}

				// 测试凭据
				if conn := p.testCredential(ctx, info, cred); conn != nil {
					// FTP认证成功，关闭连接
					conn.Quit()

					// 记录成功发现弱密码
					common.LogSuccess(fmt.Sprintf("FTP %s %s:%s", target, cred.Username, cred.Password))

					resultChan <- &ScanResult{
						Success:  true,
						Service:  "ftp",
						Username: cred.Username,
						Password: cred.Password,
					}
					return
				}
			}
			// 该worker没有找到有效凭据
			resultChan <- nil
		}()
	}

	// 收集结果
	successCount := 0
	for i := 0; i < concurrency; i++ {
		select {
		case result := <-resultChan:
			if result != nil {
				if result.Success {
					// 找到有效凭据，立即返回
					return result
				}
				// 错误结果，继续等待其他结果
			}
			successCount++
		case <-ctx.Done():
			return &ScanResult{
				Success: false,
				Service: "ftp",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	return &ScanResult{
		Success: false,
		Service: "ftp",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *FTPPlugin) identifyService(info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("FTP服务识别 %s 受限: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "ftp",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	conn, err := ftplib.DialTimeout(target, timeout)
	if err == nil {
		// 计数成功连接
		common.IncrementTCPSuccessPacketCount()
	} else {
		// 计数失败连接  
		common.IncrementTCPFailedPacketCount()
	}
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "ftp",
			Error:   err,
		}
	}
	defer conn.Quit()

	banner := "FTP"
	common.LogSuccess(fmt.Sprintf("FTP %s %s", target, banner))
	return &ScanResult{
		Success: true,
		Service: "ftp",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("ftp", func() Plugin {
		return NewFTPPlugin()
	}, []int{21, 2121, 990})
}