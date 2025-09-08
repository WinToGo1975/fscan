package services

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// RabbitMQErrorType RabbitMQ错误分类
type RabbitMQErrorType int

const (
	RabbitMQErrorAuth    RabbitMQErrorType = iota // 认证错误 - 密码错误，不重试
	RabbitMQErrorNetwork                          // 网络错误 - 连接问题，可重试
	RabbitMQErrorUnknown                          // 未知错误
)

// RabbitMQTestResult RabbitMQ测试结果
type RabbitMQTestResult struct {
	Client    *http.Client
	ErrorType RabbitMQErrorType
	Error     error
}

// isRabbitMQNetworkError 判断是否为RabbitMQ网络错误
func isRabbitMQNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// RabbitMQ网络错误关键词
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
		"connect: connection refused",
		"http: server gave http response to https client",
		"tls handshake timeout",
		"net/http: timeout awaiting response headers",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isRabbitMQAuthError 判断是否为RabbitMQ认证错误
func isRabbitMQAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// RabbitMQ认证错误关键词
	authErrors := []string{
		"authentication failed",
		"access denied",
		"invalid user",
		"login incorrect",
		"unauthorized",
		"invalid credentials",
		"permission denied",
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
		"auth failed",
		"not authorized",
		"401 unauthorized",
		"403 forbidden",
		"invalid authorization",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyRabbitMQError 分类RabbitMQ错误
func classifyRabbitMQError(err error) RabbitMQErrorType {
	if err == nil {
		return RabbitMQErrorUnknown
	}
	
	if isRabbitMQAuthError(err) {
		return RabbitMQErrorAuth
	}
	
	if isRabbitMQNetworkError(err) {
		return RabbitMQErrorNetwork
	}
	
	return RabbitMQErrorUnknown
}

type RabbitMQPlugin struct {
	plugins.BasePlugin
}

func NewRabbitMQPlugin() *RabbitMQPlugin {
	return &RabbitMQPlugin{
		BasePlugin: plugins.NewBasePlugin("rabbitmq"),
	}
}



func (p *RabbitMQPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("RabbitMQ暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	// 首先检测未授权访问
	common.LogDebug(fmt.Sprintf("RabbitMQ开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("RabbitMQ %s %s", target, result.Banner))
		return result
	}

	// 生成密码字典并开始暴力破解
	common.LogDebug(fmt.Sprintf("RabbitMQ开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("rabbitmq")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("RabbitMQ没有可用的测试凭据: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("RabbitMQ开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *RabbitMQPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，RabbitMQ默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // RabbitMQ默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("RabbitMQ并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
	// 创建工作协程池
	credChan := make(chan plugins.Credential, len(credentials))
	resultChan := make(chan *plugins.Result, concurrency)
	
	// 发送所有凭据到通道
	for _, cred := range credentials {
		credChan <- cred
	}
	close(credChan)

	// 启动worker协程
	for i := 0; i < concurrency; i++ {
		go func() {
			for cred := range credChan {
				common.LogDebug(fmt.Sprintf("RabbitMQ测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("RabbitMQ上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "rabbitmq", 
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
					testResult := p.testCredentialWithResult(ctx, info, cred)
					
					if testResult != nil && testResult.Client != nil {
						// RabbitMQ认证成功
						common.LogDebug(fmt.Sprintf("RabbitMQ认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("RabbitMQ %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "rabbitmq",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == RabbitMQErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("RabbitMQ认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == RabbitMQErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("RabbitMQ网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("RabbitMQ上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "rabbitmq",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("RabbitMQ网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("RabbitMQ未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("RabbitMQ worker完成: %s", target))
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
			return &plugins.Result{
				Success: false,
				Service: "rabbitmq",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("RabbitMQ暴力破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "rabbitmq",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}


// testAMQPProtocol 检测AMQP协议
func (p *RabbitMQPlugin) testAMQPProtocol(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("RabbitMQ开始AMQP协议检测: %s", target))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("RabbitMQ AMQP连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("RabbitMQ AMQP连接被发包限制阻止: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}
	
	common.LogDebug(fmt.Sprintf("RabbitMQ建立TCP连接: %s", target))
	// 连接到AMQP端口
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("RabbitMQ TCP连接失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	common.LogDebug(fmt.Sprintf("RabbitMQ TCP连接成功，设置超时: %s", target))
	// 设置超时
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	common.LogDebug(fmt.Sprintf("RabbitMQ发送AMQP协议头: %s", target))
	// 发送AMQP协议头请求 (AMQP 0-9-1)
	amqpHeader := []byte{0x41, 0x4d, 0x51, 0x50, 0x00, 0x00, 0x09, 0x01}
	_, err = conn.Write(amqpHeader)
	if err != nil {
		common.LogDebug(fmt.Sprintf("RabbitMQ发送AMQP握手失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   fmt.Errorf("发送AMQP握手失败: %v", err),
		}
	}

	common.LogDebug(fmt.Sprintf("RabbitMQ读取AMQP响应: %s", target))
	// 读取服务器响应
	buffer := make([]byte, 32)
	n, err := conn.Read(buffer)
	if err != nil {
		common.LogDebug(fmt.Sprintf("RabbitMQ读取AMQP响应失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   fmt.Errorf("读取AMQP响应失败: %v", err),
		}
	}

	// 调试信息
	common.LogDebug(fmt.Sprintf("RabbitMQ AMQP响应长度: %d, 前8字节: %v", n, buffer[:min(n, 8)]))

	// 检查AMQP协议头或连接开始帧
	if n >= 4 && string(buffer[:4]) == "AMQP" {
		// 服务器返回AMQP协议头
		banner := fmt.Sprintf("RabbitMQ AMQP %d.%d.%d", buffer[5], buffer[6], buffer[7])
		common.LogDebug(fmt.Sprintf("RabbitMQ AMQP协议识别成功: %s, 版本: %s", target, banner))
		common.LogSuccess(fmt.Sprintf("RabbitMQ %s %s", target, banner))
		return &plugins.Result{
			Success: true,
			Service: "rabbitmq",
			Banner:  banner,
		}
	} else if n >= 8 && buffer[0] == 0x01 && buffer[7] == 0xCE {
		// Connection.Start方法帧 (AMQP 0-9-1)
		banner := "RabbitMQ AMQP 0-9-1"
		common.LogDebug(fmt.Sprintf("RabbitMQ AMQP 0-9-1协议识别成功: %s", target))
		common.LogSuccess(fmt.Sprintf("RabbitMQ %s %s", target, banner))
		return &plugins.Result{
			Success: true,
			Service: "rabbitmq",
			Banner:  banner,
		}
	} else if n >= 8 && buffer[0] == 0x01 {
		// 可能是AMQP帧，但格式不同
		banner := "RabbitMQ AMQP"
		common.LogDebug(fmt.Sprintf("RabbitMQ AMQP协议识别成功(通用): %s", target))
		common.LogSuccess(fmt.Sprintf("RabbitMQ %s %s", target, banner))
		return &plugins.Result{
			Success: true,
			Service: "rabbitmq",
			Banner:  banner,
		}
	}

	common.LogDebug(fmt.Sprintf("RabbitMQ AMQP协议识别失败，非AMQP响应: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "rabbitmq",
		Error:   fmt.Errorf("非AMQP协议响应"),
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (p *RabbitMQPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) bool {
	testResult := p.testCredentialWithResult(ctx, info, cred)
	return testResult != nil && testResult.Client != nil
}

// testCredentialWithResult 测试RabbitMQ凭据，返回详细结果用于并发处理
func (p *RabbitMQPlugin) testCredentialWithResult(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *RabbitMQTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("RabbitMQ连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("RabbitMQ发包限制阻止连接: %s", target))
		return &RabbitMQTestResult{
			Client:    nil,
			ErrorType: RabbitMQErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	// 对于AMQP端口，尝试使用HTTP管理接口进行测试（通常是端口+10000）
	if info.Ports == "5672" || info.Ports == "5671" {
		return p.testCredentialHTTPManagement(ctx, info, cred)
	}
	
	// 对于HTTP管理端口，直接使用HTTP API测试
	return p.testCredentialHTTP(ctx, info, cred)
}

// testCredentialHTTPManagement 通过HTTP管理接口测试AMQP端口的凭据
func (p *RabbitMQPlugin) testCredentialHTTPManagement(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *RabbitMQTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 对于AMQP端口5672，尝试HTTP管理端口15672
	// 对于AMQP端口5671（SSL），尝试HTTP管理端口15671
	managementPort := "15672"
	if info.Ports == "5671" {
		managementPort = "15671"
	}
	
	managementTarget := fmt.Sprintf("%s:%s", info.Host, managementPort)
	common.LogDebug(fmt.Sprintf("RabbitMQ AMQP端口 %s 通过管理端口测试: %s %s:%s", target, managementTarget, cred.Username, cred.Password))
	
	// 创建新的HostInfo用于管理端口测试
	managementInfo := &common.HostInfo{
		Host:  info.Host,
		Ports: managementPort,
	}
	
	return p.testCredentialHTTP(ctx, managementInfo, cred)
}

// testCredentialHTTP 通过HTTP API测试凭据
func (p *RabbitMQPlugin) testCredentialHTTP(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *RabbitMQTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("RabbitMQ开始HTTP连接: %s %s:%s", target, cred.Username, cred.Password))
	
	baseURL := fmt.Sprintf("http://%s:%s", info.Host, info.Ports)
	
	client := &http.Client{
		Timeout: time.Duration(common.Timeout) * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/overview", nil)
	if err != nil {
		common.LogDebug(fmt.Sprintf("RabbitMQ创建请求失败: %s, 错误: %v", target, err))
		errorType := classifyRabbitMQError(err)
		return &RabbitMQTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	req.SetBasicAuth(cred.Username, cred.Password)
	req.Header.Set("Content-Type", "application/json")

	common.LogDebug(fmt.Sprintf("RabbitMQ发送HTTP请求: %s %s:%s", target, cred.Username, cred.Password))
	resp, err := client.Do(req)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("RabbitMQ HTTP请求失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
		errorType := classifyRabbitMQError(err)
		return &RabbitMQTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer resp.Body.Close()

	common.LogDebug(fmt.Sprintf("RabbitMQ HTTP响应状态: %s %s:%s, 状态码: %d", target, cred.Username, cred.Password, resp.StatusCode))

	if resp.StatusCode == 200 {
		common.LogDebug(fmt.Sprintf("RabbitMQ认证成功: %s %s:%s", target, cred.Username, cred.Password))
		return &RabbitMQTestResult{
			Client:    client,
			ErrorType: RabbitMQErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	} else if resp.StatusCode == 401 || resp.StatusCode == 403 {
		common.LogDebug(fmt.Sprintf("RabbitMQ认证失败: %s %s:%s, 状态码: %d", target, cred.Username, cred.Password, resp.StatusCode))
		return &RabbitMQTestResult{
			Client:    nil,
			ErrorType: RabbitMQErrorAuth,
			Error:     fmt.Errorf("认证失败，状态码: %d", resp.StatusCode),
		}
	} else {
		common.LogDebug(fmt.Sprintf("RabbitMQ意外响应状态: %s %s:%s, 状态码: %d", target, cred.Username, cred.Password, resp.StatusCode))
		return &RabbitMQTestResult{
			Client:    nil,
			ErrorType: RabbitMQErrorUnknown,
			Error:     fmt.Errorf("意外响应状态码: %d", resp.StatusCode),
		}
	}
}








// testUnauthorizedAccess 测试RabbitMQ未授权访问
func (p *RabbitMQPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("RabbitMQ未授权检测 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("RabbitMQ未授权检测被发包限制阻止: %s", target))
		return nil
	}
	
	common.LogDebug(fmt.Sprintf("RabbitMQ开始未授权访问检测: %s", target))
	
	baseURL := fmt.Sprintf("http://%s:%s", info.Host, info.Ports)
	
	client := &http.Client{
		Timeout: time.Duration(common.Timeout) * time.Second,
	}

	// 测试1: 无认证访问管理接口
	common.LogDebug(fmt.Sprintf("RabbitMQ测试无认证访问管理接口: %s", target))
	req, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/overview", nil)
	if err != nil {
		common.LogDebug(fmt.Sprintf("RabbitMQ创建无认证请求失败: %s, 错误: %v", target, err))
		return nil
	}

	resp, err := client.Do(req)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("RabbitMQ无认证访问失败: %s, 错误: %v", target, err))
	} else {
		common.IncrementTCPSuccessPacketCount()
		defer resp.Body.Close()
		
		if resp.StatusCode == 200 {
			common.LogDebug(fmt.Sprintf("RabbitMQ检测到未授权访问: %s", target))
			return &plugins.Result{
				Success: true,
				Service: "rabbitmq",
				Banner:  "未授权访问 - 无需认证即可访问管理接口",
			}
		}
	}

	// 测试2: guest用户默认访问（通常在开发环境中启用）
	common.LogDebug(fmt.Sprintf("RabbitMQ测试guest用户访问: %s", target))
	guestReq, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/overview", nil)
	if err == nil {
		guestReq.SetBasicAuth("guest", "guest")
		
		guestResp, err := client.Do(guestReq)
		if err != nil {
			common.IncrementTCPFailedPacketCount()
			common.LogDebug(fmt.Sprintf("RabbitMQ guest用户访问失败: %s, 错误: %v", target, err))
		} else {
			common.IncrementTCPSuccessPacketCount()
			defer guestResp.Body.Close()
			
			if guestResp.StatusCode == 200 {
				common.LogDebug(fmt.Sprintf("RabbitMQ检测到guest用户未授权访问: %s", target))
				return &plugins.Result{
					Success: true,
					Service: "rabbitmq",
					Banner:  "未授权访问 - guest用户默认密码",
				}
			}
		}
	}

	// 测试3: 检查是否返回敏感信息（即使认证失败）
	common.LogDebug(fmt.Sprintf("RabbitMQ检查信息泄露: %s", target))
	infoReq, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/", nil)
	if err == nil {
		infoResp, err := client.Do(infoReq)
		if err != nil {
			common.IncrementTCPFailedPacketCount()
			common.LogDebug(fmt.Sprintf("RabbitMQ信息检查失败: %s, 错误: %v", target, err))
		} else {
			common.IncrementTCPSuccessPacketCount()
			defer infoResp.Body.Close()
			
			if infoResp.StatusCode == 200 {
				body, err := io.ReadAll(infoResp.Body)
				if err == nil {
					bodyStr := strings.ToLower(string(body))
					if strings.Contains(bodyStr, "rabbitmq") && strings.Contains(bodyStr, "management") {
						common.LogDebug(fmt.Sprintf("RabbitMQ检测到管理界面信息泄露: %s", target))
						// 信息泄露不算未授权访问成功，应该继续密码爆破
						// 仅记录信息泄露，不返回成功结果
						common.LogSuccess(fmt.Sprintf("RabbitMQ %s 信息泄露 - 暴露管理界面", target))
					}
				}
			}
		}
	}

	common.LogDebug(fmt.Sprintf("RabbitMQ未检测到未授权访问: %s", target))
	return nil
}

func (p *RabbitMQPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("RabbitMQ开始服务识别: %s", target))

	// 对于AMQP端口，检测AMQP协议
	if info.Ports == "5672" || info.Ports == "5671" {
		common.LogDebug(fmt.Sprintf("RabbitMQ AMQP端口服务识别: %s", target))
		if result := p.testAMQPProtocol(ctx, info); result.Success {
			return result
		}
	}

	// 对于HTTP端口或AMQP检测失败时，尝试检测HTTP管理界面
	common.LogDebug(fmt.Sprintf("RabbitMQ HTTP管理界面服务识别: %s", target))
	return p.testManagementInterface(ctx, info)
}

// testManagementInterface 检测RabbitMQ管理界面
func (p *RabbitMQPlugin) testManagementInterface(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("RabbitMQ开始管理界面检测: %s", target))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("RabbitMQ管理接口 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("RabbitMQ管理接口检测被发包限制阻止: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}
	
	baseURL := fmt.Sprintf("http://%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("RabbitMQ访问管理界面URL: %s", baseURL))
	
	client := &http.Client{
		Timeout: time.Duration(common.Timeout) * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, "GET", baseURL, nil)
	if err != nil {
		common.LogDebug(fmt.Sprintf("RabbitMQ创建管理界面请求失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   err,
		}
	}

	common.LogDebug(fmt.Sprintf("RabbitMQ发送管理界面请求: %s", target))
	resp, err := client.Do(req)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("RabbitMQ管理界面请求失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer resp.Body.Close()

	common.LogDebug(fmt.Sprintf("RabbitMQ管理界面响应状态: %s, 状态码: %d", target, resp.StatusCode))

	var banner string
	if resp.StatusCode == 200 || resp.StatusCode == 401 {
		body, _ := io.ReadAll(resp.Body)
		bodyStr := strings.ToLower(string(body))
		common.LogDebug(fmt.Sprintf("RabbitMQ管理界面内容分析: %s, 包含rabbitmq: %v, 包含management: %v", target, strings.Contains(bodyStr, "rabbitmq"), strings.Contains(bodyStr, "management")))
		
		if strings.Contains(bodyStr, "rabbitmq") {
			banner = "RabbitMQ Management"
		} else if strings.Contains(bodyStr, "management") {
			banner = "RabbitMQ Management"
		} else {
			banner = "RabbitMQ Management"
		}
		common.LogDebug(fmt.Sprintf("RabbitMQ管理界面识别成功: %s", target))
		common.LogSuccess(fmt.Sprintf("RabbitMQ %s %s", target, banner))
		return &plugins.Result{
			Success: true,
			Service: "rabbitmq",
			Banner:  banner,
		}
	} else {
		common.LogDebug(fmt.Sprintf("RabbitMQ管理界面识别失败，状态码不匹配: %s, 状态码: %d", target, resp.StatusCode))
		return &plugins.Result{
			Success: false,
			Service: "rabbitmq",
			Error:   fmt.Errorf("无法识别为RabbitMQ服务"),
		}
	}
}

func init() {
	plugins.RegisterWithPorts("rabbitmq", func() plugins.Plugin {
		return NewRabbitMQPlugin()
	}, []int{5672, 15672, 5671})
}