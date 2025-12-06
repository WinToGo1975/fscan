//go:build plugin_vnc || !plugin_selective

package services

import (
	"context"
	"fmt"
	"strings"
	"time"

	vnc "github.com/mitchellh/go-vnc"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// VNCErrorType VNC错误分类
type VNCErrorType int

const (
	VNCErrorAuth    VNCErrorType = iota // 认证错误 - 密码错误，不重试
	VNCErrorNetwork                     // 网络错误 - 连接问题，可重试
	VNCErrorUnknown                     // 未知错误
)

// VNCTestResult VNC测试结果
type VNCTestResult struct {
	Success   bool
	ErrorType VNCErrorType
	Error     error
}

type VNCPlugin struct {
	plugins.BasePlugin
}

func NewVNCPlugin() *VNCPlugin {
	return &VNCPlugin{
		BasePlugin: plugins.NewBasePlugin("vnc"),
	}
}

// isVNCNetworkError 判断是否为VNC网络错误
func isVNCNetworkError(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())

	// VNC/RFB网络错误关键词
	networkErrors := []string{
		"connection refused",
		"timeout",
		"connection timed out",
		"i/o timeout",
		"network unreachable",
		"broken pipe",
		"connection reset by peer",
		"no route to host",
		"host is down",
		"network is down",
		"socket",
		"conn",
	}

	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}

	return false
}

// classifyVNCError 分类VNC错误
func classifyVNCError(err error) VNCErrorType {
	if err == nil {
		return VNCErrorUnknown
	}

	errStr := strings.ToLower(err.Error())

	// 网络相关错误
	if isVNCNetworkError(err) {
		return VNCErrorNetwork
	}

	// VNC安全限制错误 - 属于网络错误，需要重试
	if strings.Contains(errStr, "too many authentication failures") {
		return VNCErrorNetwork
	}

	// 认证相关错误
	authErrors := []string{
		"authentication failed",
		"auth failed",
		"password",
		"credential",
		"unauthorized",
		"access denied",
		"login failed",
		"invalid",
		"wrong",
	}

	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return VNCErrorAuth
		}
	}

	return VNCErrorUnknown
}

func init() {
	plugins.RegisterWithPorts("vnc", func() plugins.Plugin {
		return NewVNCPlugin()
	}, []int{5900, 5901, 5902, 5903, 5904, 5905})
}

func (p *VNCPlugin) Name() string {
	return "vnc"
}

func (p *VNCPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	common.LogDebug(fmt.Sprintf("VNC扫描开始: %s:%d", info.Host, info.Port))

	// 1. 检查未授权访问
	common.LogDebug(fmt.Sprintf("VNC开始检查未授权访问: %s:%d", info.Host, info.Port))
	result := p.testUnauthAccess(ctx, info)
	if result != nil && result.Success {
		common.LogDebug(fmt.Sprintf("VNC未授权访问检测成功: %s:%d", info.Host, info.Port))
		return result
	}

	// 2. 进行暴力破解
	common.LogDebug(fmt.Sprintf("VNC开始暴力破解: %s:%d", info.Host, info.Port))
	result = p.bruteForce(ctx, info)
	if result != nil && result.Success {
		common.LogDebug(fmt.Sprintf("VNC暴力破解成功: %s:%d", info.Host, info.Port))
		return result
	}

	common.LogDebug(fmt.Sprintf("VNC扫描完成: %s:%d", info.Host, info.Port))
	return nil
}

func (p *VNCPlugin) bruteForce(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("VNC开始生成凭据: %s", target))

	// 生成密码组合
	var credentials []Credential

	// 添加用户指定的密码字典
	if common.Passwords != nil {
		common.LogDebug(fmt.Sprintf("VNC使用自定义密码字典: %s, 密码数量: %d", target, len(common.Passwords)))
		for _, pass := range common.Passwords {
			credentials = append(credentials, Credential{
				Username: "", // VNC通常不使用用户名
				Password: pass,
			})
		}
	} else {
		// 默认密码列表
		defaultPasswords := []string{
			"",
			"123456",
			"password",
			"admin",
			"root",
			"vnc",
		}
		common.LogDebug(fmt.Sprintf("VNC使用默认密码字典: %s, 密码数量: %d", target, len(defaultPasswords)))
		for _, pass := range defaultPasswords {
			credentials = append(credentials, Credential{
				Username: "",
				Password: pass,
			})
		}
	}

	common.LogDebug(fmt.Sprintf("VNC开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

func (p *VNCPlugin) testUnauthAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	common.LogDebug(fmt.Sprintf("VNC未授权访问测试(go-vnc): %s", target))

	// 使用go-vnc库进行未授权检测，尝试空密码
	cred := Credential{Username: "", Password: ""}
	result := p.testCredentialWithGoVNC(ctx, info, cred)

	if result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("VNC %s 未授权访问", target))
		return &ScanResult{
			Success: true,
			Service: "vnc",
			Banner:  "未授权访问",
		}
	}

	common.LogDebug(fmt.Sprintf("VNC未授权访问检测完成，未发现漏洞: %s", target))
	return nil
}

func (p *VNCPlugin) testCredentialWithResult(ctx context.Context, info *common.HostInfo, cred Credential) *VNCTestResult {
	return p.testCredentialWithGoVNC(ctx, info, cred)
}

// testCredentialWithGoVNC 使用go-vnc库测试VNC凭据
func (p *VNCPlugin) testCredentialWithGoVNC(ctx context.Context, info *common.HostInfo, cred Credential) *VNCTestResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan *VNCTestResult, 1)

	go func() {
		common.LogDebug(fmt.Sprintf("VNC开始测试凭据(go-vnc): %s 密码: %s", target, cred.Password))
		common.LogDebug(fmt.Sprintf("VNC开始认证(go-vnc): %s 密码: %s", target, cred.Password))

		// WrapperTcpWithTimeout内部已包含发包限制检查
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err != nil {
			common.LogDebug(fmt.Sprintf("VNC连接失败(go-vnc): %s, 错误: %v", target, err))
			resultChan <- &VNCTestResult{
				Success:   false,
				ErrorType: classifyVNCError(err),
				Error:     err,
			}
			return
		}
		defer func() { _ = conn.Close() }()

		// 设置连接超时
		_ = conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

		config := &vnc.ClientConfig{
			Auth: []vnc.ClientAuth{
				&vnc.PasswordAuth{
					Password: cred.Password,
				},
			},
		}

		client, err := vnc.Client(conn, config)
		if err != nil {
			common.LogDebug(fmt.Sprintf("VNC认证失败(go-vnc): %s 密码: %s, 错误: %v", target, cred.Password, err))
			resultChan <- &VNCTestResult{
				Success:   false,
				ErrorType: classifyVNCError(err),
				Error:     err,
			}
			return
		}
		defer func() { _ = client.Close() }()

		common.LogDebug(fmt.Sprintf("VNC认证成功(go-vnc): %s 密码: %s", target, cred.Password))
		resultChan <- &VNCTestResult{
			Success:   true,
			ErrorType: VNCErrorUnknown,
			Error:     nil,
		}
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		common.LogDebug(fmt.Sprintf("VNC连接被ctx取消: %s", target))
		return &VNCTestResult{
			Success:   false,
			ErrorType: VNCErrorNetwork,
			Error:     ctx.Err(),
		}
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *VNCPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 使用ModuleThreadNum控制并发度，VNC默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20 // VNC默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("VNC并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))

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
				common.LogDebug(fmt.Sprintf("VNC测试凭据: %s 密码: %s", target, cred.Password))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("VNC上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "vnc",
						Error:   ctx.Err(),
					}
					return
				default:
				}

				// 测试凭据，最多重试3次网络错误
				var result *VNCTestResult
				maxRetries := 3

				for attempt := 1; attempt <= maxRetries; attempt++ {
					common.LogDebug(fmt.Sprintf("VNC认证尝试 %d/%d: %s 密码: %s", attempt, maxRetries, target, cred.Password))

					result = p.testCredentialWithResult(ctx, info, cred)

					// 成功直接退出
					if result.Success {
						common.LogDebug(fmt.Sprintf("VNC认证成功: %s 密码: %s", target, cred.Password))
						common.LogSuccess(fmt.Sprintf("VNC %s %s", target, cred.Password))
						resultChan <- &ScanResult{
							Success:  true,
							Service:  "vnc",
							Banner:   cred.Password,
							Password: cred.Password,
						}
						return
					}

					// 认证错误不重试
					if result.ErrorType == VNCErrorAuth {
						common.LogDebug(fmt.Sprintf("VNC认证失败(密码错误): %s 密码: %s", target, cred.Password))
						break
					}

					// 网络错误重试
					if result.ErrorType == VNCErrorNetwork && attempt < maxRetries {
						common.LogDebug(fmt.Sprintf("VNC网络错误，准备重试: %s 密码: %s, 错误: %v", target, cred.Password, result.Error))
						time.Sleep(time.Duration(attempt) * time.Second) // 指数退避
						continue
					}

					// 其他错误或最后一次尝试
					common.LogDebug(fmt.Sprintf("VNC认证失败: %s 密码: %s, 错误类型: %d, 错误: %v", target, cred.Password, result.ErrorType, result.Error))
					break
				}
			}

			// 未找到有效凭据
			resultChan <- &ScanResult{
				Success: false,
				Service: "vnc",
			}
		}()
	}

	// 等待第一个成功结果或所有协程完成
	successCount := 0
	for i := 0; i < concurrency; i++ {
		result := <-resultChan
		if result.Success {
			common.LogDebug(fmt.Sprintf("VNC并发暴力破解成功: %s", target))
			return result
		}
		successCount++
	}

	common.LogDebug(fmt.Sprintf("VNC并发暴力破解完成，未找到有效凭据: %s", target))
	return &ScanResult{
		Success: false,
		Service: "vnc",
	}
}
