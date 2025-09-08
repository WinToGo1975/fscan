package services

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// MemcachedErrorType Memcached错误分类
type MemcachedErrorType int

const (
	MemcachedErrorAuth    MemcachedErrorType = iota // 认证错误 - 密码错误，不重试
	MemcachedErrorNetwork                           // 网络错误 - 连接问题，可重试
	MemcachedErrorUnknown                           // 未知错误
)

// MemcachedTestResult Memcached测试结果
type MemcachedTestResult struct {
	Client    net.Conn
	ErrorType MemcachedErrorType
	Error     error
}

// isMemcachedNetworkError 判断是否为Memcached网络错误
func isMemcachedNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Memcached网络错误关键词
	networkErrors := []string{
		"connection refused",
		"timeout",
		"connection timed out",
		"i/o timeout",
		"network unreachable",
		"broken pipe",
		"connection reset by peer",
		"no route to host",
		"connection aborted",
		"host is down",
		"dial tcp",
		"connection closed",
		"eof",
		"network error",
		"context deadline exceeded",
		"server closed the connection",
		"connection lost",
		"read: connection reset by peer",
		"write: broken pipe",
		"no such host",
		"connection failure",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isMemcachedAuthError 判断是否为Memcached认证错误
func isMemcachedAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Memcached认证错误关键词
	authErrors := []string{
		"authentication failed",
		"unauthorized",
		"invalid credentials",
		"access denied",
		"wrong username or password",
		"invalid username",
		"invalid password",
		"bad credentials",
		"authentication failure",
		"login failed",
		"credential",
		"user not found",
		"invalid account",
		"password incorrect",
		"invalid login",
		"authentication error",
		"permission denied",
		"auth failed",
		"not authorized",
		"sasl authentication failed",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyMemcachedError 分类Memcached错误
func classifyMemcachedError(err error) MemcachedErrorType {
	if err == nil {
		return MemcachedErrorUnknown
	}
	
	if isMemcachedAuthError(err) {
		return MemcachedErrorAuth
	}
	
	if isMemcachedNetworkError(err) {
		return MemcachedErrorNetwork
	}
	
	return MemcachedErrorUnknown
}

type MemcachedPlugin struct {
	plugins.BasePlugin
}

func NewMemcachedPlugin() *MemcachedPlugin {
	return &MemcachedPlugin{
		BasePlugin: plugins.NewBasePlugin("memcached"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *MemcachedPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，Memcached默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // Memcached默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("Memcached并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
	// 创建工作协程池
	credChan := make(chan plugins.Credential, len(credentials))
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
				common.LogDebug(fmt.Sprintf("Memcached测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Memcached上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "memcached", 
						Error:   ctx.Err(),
					}
					return
				default:
				}

				// 带重试机制的凭据测试
				maxRetries := 3
				retryDelay := 1 * time.Second
				
				for attempt := 0; attempt < maxRetries; attempt++ {
					// 测试凭据
					testResult := p.testCredential(ctx, info, cred)
					
					if testResult != nil && testResult.Client != nil {
						// Memcached认证成功
						common.LogDebug(fmt.Sprintf("Memcached认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("Memcached %s %s:%s", target, cred.Username, cred.Password))

						testResult.Client.Close() // 关闭连接
						resultChan <- &ScanResult{
							Success:  true,
							Service:  "memcached",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == MemcachedErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("Memcached认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == MemcachedErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("Memcached网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("Memcached上下文取消，停止重试: %s", target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "memcached",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("Memcached网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("Memcached未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Memcached worker完成: %s", target))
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
				Service: "memcached",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("Memcached暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "memcached",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}



func (p *MemcachedPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("Memcached暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	common.LogDebug(fmt.Sprintf("Memcached开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("Memcached %s 未授权访问", target))
		return result
	}

	common.LogDebug(fmt.Sprintf("Memcached开始生成凭据: %s", target))
	credentials := GenerateCredentials("memcached")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("Memcached没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "memcached",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("Memcached开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


func (p *MemcachedPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Memcached未授权检测 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Memcached未授权检测被发包限制阻止: %s", target))
		return nil
	}
	
	common.LogDebug(fmt.Sprintf("Memcached开始未授权访问检测: %s", target))
	
	conn := p.connectToMemcached(ctx, info)
	if conn == nil {
		common.LogDebug(fmt.Sprintf("Memcached未授权访问连接失败: %s", target))
		return nil
	}
	defer conn.Close()

	common.LogDebug(fmt.Sprintf("Memcached测试基本命令(未授权): %s", target))
	if p.testBasicCommand(conn) {
		common.LogDebug(fmt.Sprintf("Memcached检测到未授权访问: %s", target))
		return &ScanResult{
			Success: true,
			Service: "memcached",
			Banner:  "未授权访问",
		}
	}

	common.LogDebug(fmt.Sprintf("Memcached未授权访问检测失败: %s", target))
	return nil
}

// testCredential 测试Memcached凭据，返回详细结果用于并发处理
func (p *MemcachedPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *MemcachedTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Memcached连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Memcached发包限制阻止连接: %s", target))
		return &MemcachedTestResult{
			Client:    nil,
			ErrorType: MemcachedErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("Memcached开始连接: %s %s:%s", target, cred.Username, cred.Password))
	
	conn := p.connectToMemcached(ctx, info)
	if conn == nil {
		common.LogDebug(fmt.Sprintf("Memcached连接失败: %s", target))
		return &MemcachedTestResult{
			Client:    nil,
			ErrorType: MemcachedErrorNetwork,
			Error:     fmt.Errorf("连接失败"),
		}
	}

	// Memcached通常不需要认证，或者使用SASL认证
	// 这里我们测试基本连接和命令执行
	common.LogDebug(fmt.Sprintf("Memcached测试基本命令: %s", target))
	if p.testBasicCommand(conn) {
		common.LogDebug(fmt.Sprintf("Memcached基本命令成功: %s", target))
		return &MemcachedTestResult{
			Client:    conn,
			ErrorType: MemcachedErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	}

	conn.Close()
	common.LogDebug(fmt.Sprintf("Memcached基本命令失败: %s", target))
	return &MemcachedTestResult{
		Client:    nil,
		ErrorType: MemcachedErrorAuth,
		Error:     fmt.Errorf("基本命令失败"),
	}
}

func (p *MemcachedPlugin) connectToMemcached(ctx context.Context, info *common.HostInfo) net.Conn {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Memcached连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Memcached连接发包限制: %s, 原因: %s", target, reason))
		return nil
	}
	
	timeout := time.Duration(common.Timeout) * time.Second
	common.LogDebug(fmt.Sprintf("Memcached尝试TCP连接: %s, 超时: %v", target, timeout))

	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Memcached TCP连接失败: %s, 错误: %v", target, err))
		return nil
	}
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("Memcached TCP连接成功: %s", target))

	conn.SetDeadline(time.Now().Add(timeout))

	return conn
}

func (p *MemcachedPlugin) testBasicCommand(conn net.Conn) bool {
	timeout := time.Duration(common.Timeout) * time.Second
	
	conn.SetWriteDeadline(time.Now().Add(timeout))
	common.LogDebug(fmt.Sprintf("Memcached发送version命令"))
	if _, err := conn.Write([]byte("version\r\n")); err != nil {
		common.LogDebug(fmt.Sprintf("Memcached发送version命令失败: %v", err))
		return false
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 1024)
	n, err := conn.Read(response)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Memcached读取version响应失败: %v", err))
		return false
	}

	responseStr := string(response[:n])
	common.LogDebug(fmt.Sprintf("Memcached version响应: %s", strings.TrimSpace(responseStr)))
	
	isValid := strings.Contains(responseStr, "VERSION") || strings.Contains(responseStr, "memcached")
	common.LogDebug(fmt.Sprintf("Memcached version命令验证结果: %v", isValid))
	
	return isValid
}








func (p *MemcachedPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("Memcached开始服务识别: %s", target))

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Memcached识别 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Memcached服务识别被发包限制阻止: %s", target))
		return &ScanResult{
			Success: false,
			Service: "memcached",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("Memcached尝试连接进行服务识别: %s", target))
	conn := p.connectToMemcached(ctx, info)
	if conn == nil {
		common.LogDebug(fmt.Sprintf("Memcached服务识别连接失败: %s", target))
		return &ScanResult{
			Success: false,
			Service: "memcached",
			Error:   fmt.Errorf("无法连接到Memcached服务"),
		}
	}
	defer conn.Close()

	banner := "Memcached"
	common.LogDebug(fmt.Sprintf("Memcached测试基本命令进行服务识别: %s", target))
	if p.testBasicCommand(conn) {
		common.LogDebug(fmt.Sprintf("Memcached服务识别成功: %s", target))
		common.LogSuccess(fmt.Sprintf("Memcached %s %s", target, banner))
		return &ScanResult{
			Success: true,
			Service: "memcached",
			Banner:  banner,
		}
	}

	common.LogDebug(fmt.Sprintf("Memcached无法识别为服务: %s", target))
	return &ScanResult{
		Success: false,
		Service: "memcached",
		Error:   fmt.Errorf("无法识别为Memcached服务"),
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("memcached", func() Plugin {
		return NewMemcachedPlugin()
	}, []int{11211, 11212, 11213})
}