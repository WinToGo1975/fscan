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

// TelnetErrorType Telnet错误分类
type TelnetErrorType int

const (
	TelnetErrorAuth    TelnetErrorType = iota // 认证错误 - 密码错误，不重试
	TelnetErrorNetwork                        // 网络错误 - 连接问题，可重试
	TelnetErrorUnknown                        // 未知错误
)

// TelnetTestResult Telnet测试结果
type TelnetTestResult struct {
	Success   bool
	ErrorType TelnetErrorType
	Error     error
}

type TelnetPlugin struct {
	plugins.BasePlugin
}

func NewTelnetPlugin() *TelnetPlugin {
	return &TelnetPlugin{
		BasePlugin: plugins.NewBasePlugin("telnet"),
	}
}

// isTelnetNetworkError 判断是否为Telnet网络错误
func isTelnetNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Telnet网络错误关键词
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
		"telnet: server closed connection",
		"telnet: connection has been closed",
		"read tcp",
		"write tcp",
		"use of closed network connection",
		"protocol error",
		"handshake failed",
		"unexpected end of stream",
		"connection dropped",
		"remote host closed connection",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isTelnetAuthError 判断是否为Telnet认证错误
func isTelnetAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Telnet认证错误关键词
	authErrors := []string{
		"authentication failed",
		"authentication failure",
		"auth failed",
		"login failed",
		"invalid credentials",
		"invalid password",
		"invalid username",
		"access denied",
		"login incorrect",
		"permission denied",
		"bad password",
		"wrong password",
		"incorrect login",
		"login failure",
		"invalid login",
		"authentication error",
		"unauthorized",
		"credentials rejected",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyTelnetError 分类Telnet错误
func classifyTelnetError(err error) TelnetErrorType {
	if err == nil {
		return TelnetErrorUnknown
	}
	
	if isTelnetNetworkError(err) {
		return TelnetErrorNetwork
	}
	
	if isTelnetAuthError(err) {
		return TelnetErrorAuth
	}
	
	return TelnetErrorUnknown
}

func (p *TelnetPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("Telnet扫描开始: %s", target))

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("Telnet暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	// 首先检测未授权访问（最重要的安全检查）
	common.LogDebug(fmt.Sprintf("Telnet开始检查未授权访问: %s", target))
	if result := p.testUnauthAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("Telnet %s %s", target, result.Banner))
		return result
	}

	// 生成密码字典并开始暴力破解
	common.LogDebug(fmt.Sprintf("Telnet开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("telnet")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("Telnet没有可用的测试凭据: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "telnet",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("Telnet开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// testUnauthAccess 测试Telnet未授权访问
func (p *TelnetPlugin) testUnauthAccess(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("Telnet开始未授权访问检测: %s", target))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("Telnet未授权检测受限: %s, 原因: %s", target, reason))
		common.LogError(fmt.Sprintf("Telnet未授权检测 %s 受限: %s", target, reason))
		return nil
	}
	
	common.LogDebug(fmt.Sprintf("Telnet尝试连接: %s", target))
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Telnet连接失败: %s, 错误: %v", target, err))
		return nil
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()
	
	common.LogDebug(fmt.Sprintf("Telnet连接成功: %s", target))
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	common.LogDebug(fmt.Sprintf("Telnet读取初始响应: %s", target))
	buffer := make([]byte, 1024)
	
	// 读取初始响应，检查是否直接获得shell
	attempts := 0
	maxAttempts := 10
	
	for attempts < maxAttempts {
		attempts++
		common.LogDebug(fmt.Sprintf("Telnet未授权检测第%d次尝试: %s", attempts, target))
		
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Telnet未授权检测读取失败: %s, 第%d次, 错误: %v", target, attempts, err))
			time.Sleep(500 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("Telnet未授权检测响应: %s, 第%d次: %q -> %q", target, attempts, response, cleaned))
		
		// 处理IAC协商
		p.handleIACNegotiation(conn, buffer[:n])
		
		// 检查是否直接获得shell提示符（无需认证）
		if p.isShellPrompt(cleaned) {
			common.LogDebug(fmt.Sprintf("Telnet检测到未授权shell访问: %s", target))
			return &plugins.Result{
				Success: true,
				Service: "telnet",
				Banner:  "Telnet远程终端服务 (未授权访问)",
			}
		}
		
		// 检查是否需要登录（正常情况）
		if strings.Contains(strings.ToLower(cleaned), "login") ||
		   strings.Contains(strings.ToLower(cleaned), "username") ||
		   strings.Contains(cleaned, ":") {
			common.LogDebug(fmt.Sprintf("Telnet检测到需要认证: %s", target))
			break
		}
		
		time.Sleep(500 * time.Millisecond)
	}
	
	common.LogDebug(fmt.Sprintf("Telnet未授权访问检测完成，需要认证: %s", target))
	return nil
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *TelnetPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，Telnet默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // Telnet默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}
	common.LogDebug(fmt.Sprintf("Telnet并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("Telnet测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Telnet上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "telnet", 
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
					
					if testResult != nil && testResult.Success {
						// Telnet认证成功
						common.LogDebug(fmt.Sprintf("Telnet认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("Telnet %s %s:%s", target, cred.Username, cred.Password))
						
						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "telnet",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == TelnetErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("Telnet认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == TelnetErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("Telnet网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("Telnet上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "telnet",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("Telnet网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("Telnet未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
		}()
	}
	
	// 等待第一个成功结果或所有协程完成
	completedWorkers := 0
	for completedWorkers < concurrency {
		select {
		case result := <-resultChan:
			if result.Success {
				common.LogDebug(fmt.Sprintf("Telnet并发破解成功: %s", target))
				return result
			}
			completedWorkers++
			
		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("Telnet并发破解被取消: %s", target))
			return &plugins.Result{
				Success: false,
				Service: "telnet",
				Error:   ctx.Err(),
			}
		}
	}
	
	common.LogDebug(fmt.Sprintf("Telnet并发破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "telnet",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testCredentialWithResult 测试Telnet凭据并返回详细结果（支持错误分类）
func (p *TelnetPlugin) testCredentialWithResult(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *TelnetTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("Telnet开始测试凭据: %s %s:%s", target, cred.Username, cred.Password))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		err := fmt.Errorf("发包受限: %s", reason)
		common.LogDebug(fmt.Sprintf("Telnet认证测试受限: %s, 原因: %s", target, reason))
		return &TelnetTestResult{
			Success:   false,
			ErrorType: classifyTelnetError(err),
			Error:     err,
		}
	}
	
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Telnet连接失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
		return &TelnetTestResult{
			Success:   false,
			ErrorType: classifyTelnetError(err),
			Error:     err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()
	
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))
	
	common.LogDebug(fmt.Sprintf("Telnet开始认证流程: %s %s:%s", target, cred.Username, cred.Password))
	if p.performTelnetAuth(conn, cred.Username, cred.Password) {
		common.LogDebug(fmt.Sprintf("Telnet认证成功: %s %s:%s", target, cred.Username, cred.Password))
		return &TelnetTestResult{
			Success:   true,
			ErrorType: TelnetErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	} else {
		err := fmt.Errorf("认证失败")
		common.LogDebug(fmt.Sprintf("Telnet认证失败: %s %s:%s", target, cred.Username, cred.Password))
		return &TelnetTestResult{
			Success:   false,
			ErrorType: TelnetErrorAuth, // 认证失败归类为认证错误
			Error:     err,
		}
	}
}

// testTelnetCredential 测试telnet凭据（保留用于向后兼容）
func (p *TelnetPlugin) testTelnetCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) bool {
	// 转换为新的接口调用，保持向后兼容
	result := p.testCredentialWithResult(ctx, info, cred)
	return result != nil && result.Success
}

// performTelnetAuth 执行Telnet认证（优化版本）
func (p *TelnetPlugin) performTelnetAuth(conn net.Conn, username, password string) bool {
	buffer := make([]byte, 1024)
	common.LogDebug(fmt.Sprintf("Telnet认证开始: 用户%s, 密码%s", username, password))
	
	// 处理IAC协商并等待真正的登录提示
	loginPromptReceived := false
	attempts := 0
	maxAttempts := 10 // 最多尝试10次读取
	common.LogDebug(fmt.Sprintf("Telnet开始等待登录提示: 最大尝试%d次", maxAttempts))
	
	for attempts < maxAttempts && !loginPromptReceived {
		attempts++
		common.LogDebug(fmt.Sprintf("Telnet等待登录提示第%d次尝试", attempts))
		
		// 设置较短的读取超时
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Telnet登录提示第%d次读取失败: %v", attempts, err))
			time.Sleep(200 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		common.LogDebug(fmt.Sprintf("Telnet登录提示第%d次原始响应: %q", attempts, response))
		
		// 处理IAC协商
		p.handleIACNegotiation(conn, buffer[:n])
		
		// 清理响应
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("Telnet登录提示第%d次清理后: %q", attempts, cleaned))
		
		// 检查是否为shell提示符（无需认证）
		if p.isShellPrompt(cleaned) {
			common.LogDebug(fmt.Sprintf("Telnet检测到shell提示符，无需认证: %s", cleaned))
			return true
		}
		
		// 检查是否收到登录提示
		if strings.Contains(strings.ToLower(cleaned), "login") ||
		   strings.Contains(strings.ToLower(cleaned), "username") ||
		   strings.Contains(cleaned, ":") { // 简单的提示符检测
			loginPromptReceived = true
			common.LogDebug(fmt.Sprintf("Telnet检测到登录提示: %s", cleaned))
			break
		}
		
		time.Sleep(200 * time.Millisecond)
	}
	
	if !loginPromptReceived {
		common.LogDebug(fmt.Sprintf("Telnet未在%d次尝试中检测到登录提示", maxAttempts))
		return false
	}
	
	// 发送用户名
	common.LogDebug(fmt.Sprintf("Telnet发送用户名: %s", username))
	_, err := conn.Write([]byte(username + "\r\n"))
	if err != nil {
		common.LogDebug(fmt.Sprintf("Telnet发送用户名失败: %v", err))
		return false
	}
	
	// 等待密码提示
	time.Sleep(500 * time.Millisecond)
	passwordPromptReceived := false
	attempts = 0
	maxPasswordAttempts := 5
	common.LogDebug(fmt.Sprintf("Telnet开始等待密码提示: 最大尝试%d次", maxPasswordAttempts))
	
	for attempts < maxPasswordAttempts && !passwordPromptReceived {
		attempts++
		common.LogDebug(fmt.Sprintf("Telnet等待密码提示第%d次尝试", attempts))
		
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Telnet密码提示第%d次读取失败: %v", attempts, err))
			time.Sleep(200 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("Telnet密码提示第%d次响应: %q -> %q", attempts, response, cleaned))
		
		if strings.Contains(strings.ToLower(cleaned), "password") ||
		   strings.Contains(cleaned, ":") {
			passwordPromptReceived = true
			common.LogDebug(fmt.Sprintf("Telnet检测到密码提示: %s", cleaned))
			break
		}
		
		time.Sleep(200 * time.Millisecond)
	}
	
	if !passwordPromptReceived {
		common.LogDebug(fmt.Sprintf("Telnet未检测到密码提示"))
		return false
	}
	
	// 发送密码
	common.LogDebug(fmt.Sprintf("Telnet发送密码: %s", password))
	_, err = conn.Write([]byte(password + "\r\n"))
	if err != nil {
		common.LogDebug(fmt.Sprintf("Telnet发送密码失败: %v", err))
		return false
	}
	
	// 检查登录结果
	time.Sleep(1000 * time.Millisecond)
	attempts = 0
	maxResultAttempts := 5
	common.LogDebug(fmt.Sprintf("Telnet开始检查登录结果: 最大尝试%d次", maxResultAttempts))
	
	for attempts < maxResultAttempts {
		attempts++
		common.LogDebug(fmt.Sprintf("Telnet检查登录结果第%d次尝试", attempts))
		
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Telnet登录结果第%d次读取失败: %v", attempts, err))
			time.Sleep(200 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("Telnet登录结果第%d次响应: %q -> %q", attempts, response, cleaned))
		
		// 检查登录成功或失败
		if p.isLoginSuccess(cleaned) {
			common.LogDebug(fmt.Sprintf("Telnet登录成功! 响应: %s", cleaned))
			return true
		}
		
		if p.isLoginFailed(cleaned) {
			common.LogDebug(fmt.Sprintf("Telnet登录失败! 响应: %s", cleaned))
			return false
		}
		
		time.Sleep(200 * time.Millisecond)
	}
	
	common.LogDebug(fmt.Sprintf("Telnet无法确定登录结果。最后一次响应: %s", p.cleanResponse(string(buffer[:0]))))
	return false
}

// performSimpleTelnetAuth 执行简单的telnet认证（已废弃，使用performTelnetAuth）
func (p *TelnetPlugin) performSimpleTelnetAuth(conn net.Conn, username, password string) bool {
	// 为了向后兼容，调用新的认证函数
	return p.performTelnetAuth(conn, username, password)
}

// performTelnetAuthLegacy 原有的认证实现逻辑（保留以备故障排除）
func (p *TelnetPlugin) performTelnetAuthLegacy(conn net.Conn, username, password string) bool {
	buffer := make([]byte, 1024)
	
	// 处理IAC协商并等待真正的登录提示
	loginPromptReceived := false
	attempts := 0
	maxAttempts := 10 // 最多尝试10次读取
	
	for attempts < maxAttempts && !loginPromptReceived {
		attempts++
		
		// 设置较短的读取超时
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("第%d次读取失败: %v", attempts, err))
			time.Sleep(200 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		
		// 处理IAC协商
		p.handleIACNegotiation(conn, buffer[:n])
		
		// 清理响应
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("第%d次响应[%s:%s]: %q -> %q", attempts, username, password, response, cleaned))
		
		// 检查是否为shell提示符（无需认证）
		if p.isShellPrompt(cleaned) {
			common.LogDebug(fmt.Sprintf("检测到shell提示符，无需认证"))
			return true
		}
		
		// 检查是否收到登录提示
		if strings.Contains(strings.ToLower(cleaned), "login") ||
		   strings.Contains(strings.ToLower(cleaned), "username") ||
		   strings.Contains(cleaned, ":") { // 简单的提示符检测
			loginPromptReceived = true
			common.LogDebug(fmt.Sprintf("检测到登录提示"))
			break
		}
		
		time.Sleep(200 * time.Millisecond)
	}
	
	if !loginPromptReceived {
		common.LogDebug(fmt.Sprintf("未在%d次尝试中检测到登录提示", maxAttempts))
		return false
	}
	
	// 发送用户名
	common.LogDebug(fmt.Sprintf("发送用户名: %s", username))
	_, err := conn.Write([]byte(username + "\r\n"))
	if err != nil {
		return false
	}
	
	// 等待密码提示
	time.Sleep(500 * time.Millisecond)
	passwordPromptReceived := false
	attempts = 0
	
	for attempts < 5 && !passwordPromptReceived {
		attempts++
		
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("读取密码提示第%d次失败: %v", attempts, err))
			time.Sleep(200 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("密码提示第%d次响应: %q -> %q", attempts, response, cleaned))
		
		if strings.Contains(strings.ToLower(cleaned), "password") ||
		   strings.Contains(cleaned, ":") {
			passwordPromptReceived = true
			common.LogDebug(fmt.Sprintf("检测到密码提示"))
			break
		}
		
		time.Sleep(200 * time.Millisecond)
	}
	
	if !passwordPromptReceived {
		common.LogDebug(fmt.Sprintf("未检测到密码提示"))
		return false
	}
	
	// 发送密码
	common.LogDebug(fmt.Sprintf("发送密码: %s", password))
	_, err = conn.Write([]byte(password + "\r\n"))
	if err != nil {
		return false
	}
	
	// 检查登录结果
	time.Sleep(1000 * time.Millisecond)
	attempts = 0
	
	for attempts < 5 {
		attempts++
		
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("读取登录结果第%d次失败: %v", attempts, err))
			time.Sleep(200 * time.Millisecond)
			continue
		}
		
		response := string(buffer[:n])
		cleaned := p.cleanResponse(response)
		common.LogDebug(fmt.Sprintf("登录结果第%d次响应: %q -> %q", attempts, response, cleaned))
		
		// 检查登录成功或失败
		if p.isLoginSuccess(cleaned) {
			common.LogDebug(fmt.Sprintf("登录成功!"))
			return true
		}
		
		if p.isLoginFailed(cleaned) {
			common.LogDebug(fmt.Sprintf("登录失败!"))
			return false
		}
		
		time.Sleep(200 * time.Millisecond)
	}
	
	common.LogDebug(fmt.Sprintf("无法确定登录结果"))
	return false
}

// handleIACNegotiation 处理IAC协商（优化版本）
func (p *TelnetPlugin) handleIACNegotiation(conn net.Conn, data []byte) {
	iacCommands := 0
	for i := 0; i < len(data); i++ {
		if data[i] == 255 && i+2 < len(data) { // IAC
			cmd := data[i+1]
			opt := data[i+2]
			iacCommands++
			
			common.LogDebug(fmt.Sprintf("Telnet检测到IAC命令: cmd=%d, opt=%d", cmd, opt))
			
			// 简单响应策略：拒绝所有选项
			switch cmd {
			case 251: // WILL
				// 回应DONT
				if _, err := conn.Write([]byte{255, 254, opt}); err != nil {
					common.LogDebug(fmt.Sprintf("Telnet IAC DONT响应失败: %v", err))
				} else {
					common.LogDebug(fmt.Sprintf("Telnet IAC响应: DONT %d", opt))
				}
			case 253: // DO
				// 回应WONT
				if _, err := conn.Write([]byte{255, 252, opt}); err != nil {
					common.LogDebug(fmt.Sprintf("Telnet IAC WONT响应失败: %v", err))
				} else {
					common.LogDebug(fmt.Sprintf("Telnet IAC响应: WONT %d", opt))
				}
			case 252: // WONT
				common.LogDebug(fmt.Sprintf("Telnet收到WONT %d，忽略", opt))
			case 254: // DONT
				common.LogDebug(fmt.Sprintf("Telnet收到DONT %d，忽略", opt))
			default:
				common.LogDebug(fmt.Sprintf("Telnet未知IAC命令: cmd=%d, opt=%d", cmd, opt))
			}
			i += 2
		}
	}
	if iacCommands > 0 {
		common.LogDebug(fmt.Sprintf("Telnet处理了%d个IAC命令", iacCommands))
	}
}

// cleanResponse 清理telnet响应中的IAC命令（优化版本）
func (p *TelnetPlugin) cleanResponse(data string) string {
	originalLen := len(data)
	var result strings.Builder
	skippedIAC := 0
	
	for i := 0; i < len(data); i++ {
		b := data[i]
		// 跳过IAC命令序列
		if b == 255 && i+2 < len(data) {
			i += 2
			skippedIAC++
			continue
		}
		// 保留可打印字符和控制字符
		if (b >= 32 && b <= 126) || b == '\r' || b == '\n' || b == '\t' {
			result.WriteByte(b)
		} else if b < 32 && b != 0 {
			// 记录未知控制字符
			common.LogDebug(fmt.Sprintf("Telnet检测到控制字符: %d (0x%02x)", b, b))
		}
	}
	
	cleaned := result.String()
	if skippedIAC > 0 || len(cleaned) != originalLen {
		common.LogDebug(fmt.Sprintf("Telnet数据清理: 原始长度=%d, 跳过IAC=%d, 清理后=%d", originalLen, skippedIAC, len(cleaned)))
	}
	
	return strings.TrimSpace(cleaned)
}

// isShellPrompt 检查是否为shell提示符（增强版本）
func (p *TelnetPlugin) isShellPrompt(data string) bool {
	if data == "" {
		return false
	}
	
	data = strings.ToLower(strings.TrimSpace(data))
	common.LogDebug(fmt.Sprintf("Telnet检查shell提示符: %q", data))
	
	// 常见的shell提示符模式
	shellPrompts := []string{
		"$",      // Unix/Linux shell
		"#",      // Root shell
		">",      // Windows command
		"~$",     // Home directory
		"]$",     // Some shells
		")#",     // Some root shells
		"bash",   // Bash prompt
		"shell",  // Generic shell
		"cmd",    // Windows
	}
	
	for _, prompt := range shellPrompts {
		if strings.Contains(data, prompt) {
			common.LogDebug(fmt.Sprintf("Telnet检测到shell提示符: %s", prompt))
			return true
		}
	}
	
	return false
}

// isLoginSuccess 检查登录是否成功（增强版本）
func (p *TelnetPlugin) isLoginSuccess(data string) bool {
	if data == "" {
		return false
	}
	
	data = strings.ToLower(strings.TrimSpace(data))
	common.LogDebug(fmt.Sprintf("Telnet检查登录成功标识: %q", data))
	
	// 检查shell提示符（最可靠的成功标识）
	if p.isShellPrompt(data) {
		common.LogDebug(fmt.Sprintf("Telnet通过shell提示符确认成功"))
		return true
	}
	
	// 检查成功欢迎信息
	successIndicators := []string{
		"welcome",
		"last login",
		"successful",
		"logged in",
		"login successful",
		"authentication successful",
		"welcome to",
		"successfully logged",
		"login ok",
		"connected to",
		"logged on",
	}
	
	for _, indicator := range successIndicators {
		if strings.Contains(data, indicator) {
			common.LogDebug(fmt.Sprintf("Telnet通过成功标识确认: %s", indicator))
			return true
		}
	}
	
	return false
}

// isLoginFailed 检查登录是否失败（增强版本）
func (p *TelnetPlugin) isLoginFailed(data string) bool {
	if data == "" {
		return false
	}
	
	data = strings.ToLower(strings.TrimSpace(data))
	common.LogDebug(fmt.Sprintf("Telnet检查登录失败标识: %q", data))
	
	// 检查失败标识
	failureIndicators := []string{
		"incorrect",
		"failed",
		"denied",
		"invalid",
		"wrong",
		"bad",
		"error",
		"authentication failed",
		"login failed",
		"access denied",
		"permission denied",
		"authentication error",
		"login incorrect",
		"invalid password",
		"invalid username",
		"unauthorized",
		"login failure",
		"connection refused",
	}
	
	for _, indicator := range failureIndicators {
		if strings.Contains(data, indicator) {
			common.LogDebug(fmt.Sprintf("Telnet通过失败标识确认: %s", indicator))
			return true
		}
	}
	
	// 检查是否重新出现登录提示（表示上一次尝试失败）
	repeatPrompts := []string{
		"login:",
		"username:",
		"user:",
		"name:",
	}
	
	for _, prompt := range repeatPrompts {
		if strings.Contains(data, prompt) {
			common.LogDebug(fmt.Sprintf("Telnet检测到重复登录提示，表示失败: %s", prompt))
			return true
		}
	}
	
	return false
}

func (p *TelnetPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("Telnet服务识别开始: %s", target))

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("Telnet服务识别受限: %s, 原因: %s", target, reason))
		common.LogError(fmt.Sprintf("Telnet服务识别 %s 受限: %s", target, reason))
		return &plugins.Result{
			Success: false,
			Service: "telnet",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("Telnet服务识别开始连接: %s", target))
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Telnet服务识别连接失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "telnet",
			Error:   err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	common.LogDebug(fmt.Sprintf("Telnet服务识别连接成功: %s", target))
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	buffer := make([]byte, 2048) // 增大缓冲区
	common.LogDebug(fmt.Sprintf("Telnet服务识别读取响应: %s", target))
	n, err := conn.Read(buffer)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Telnet服务识别读取失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "telnet",
			Error:   err,
		}
	}

	rawData := string(buffer[:n])
	common.LogDebug(fmt.Sprintf("Telnet服务识别原始响应: %s, 长度: %d, 内容: %q", target, len(rawData), rawData))
	
	// 处理IAC协商
	p.handleIACNegotiation(conn, buffer[:n])
	
	// 清理telnet数据
	cleaned := p.cleanResponse(rawData)
	common.LogDebug(fmt.Sprintf("Telnet服务识别清理后: %s, 内容: %q", target, cleaned))
	
	var banner string
	var serviceType string
	
	// 分析服务类型
	if p.isShellPrompt(cleaned) {
		banner = "Telnet远程终端服务 (未授权访问)"
		serviceType = "unauthorized"
		common.LogDebug(fmt.Sprintf("Telnet服务识别: 检测到未授权访问 - %s", target))
	} else if strings.Contains(strings.ToLower(cleaned), "login") || 
			  strings.Contains(strings.ToLower(cleaned), "username") ||
			  strings.Contains(strings.ToLower(cleaned), "user") {
		banner = "Telnet远程终端服务 (需要认证)"
		serviceType = "authenticated"
		common.LogDebug(fmt.Sprintf("Telnet服务识别: 检测到需要认证 - %s", target))
	} else if strings.Contains(strings.ToLower(cleaned), "password") {
		banner = "Telnet远程终端服务 (只需密码)"
		serviceType = "password_only"
		common.LogDebug(fmt.Sprintf("Telnet服务识别: 检测到只需密码 - %s", target))
	} else if cleaned != "" {
		banner = fmt.Sprintf("Telnet远程终端服务 (自定义欢迎: %s)", strings.TrimSpace(cleaned)[:50])
		if len(cleaned) > 50 {
			banner += "..."
		}
		serviceType = "custom"
		common.LogDebug(fmt.Sprintf("Telnet服务识别: 检测到自定义欢迎信息 - %s", target))
	} else {
		banner = "Telnet远程终端服务"
		serviceType = "standard"
		common.LogDebug(fmt.Sprintf("Telnet服务识别: 检测到标准服务 - %s", target))
	}

	common.LogDebug(fmt.Sprintf("Telnet服务识别完成: %s, 类型: %s, 标识: %s", target, serviceType, banner))
	common.LogSuccess(fmt.Sprintf("Telnet %s %s", target, banner))

	return &plugins.Result{
		Success: true,
		Service: "telnet",
		Banner:  banner,
	}
}

func init() {
	plugins.RegisterWithPorts("telnet", func() plugins.Plugin {
		return NewTelnetPlugin()
	}, []int{23, 2323})
}