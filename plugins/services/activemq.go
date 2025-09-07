package services

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// ActiveMQErrorType ActiveMQ错误分类
type ActiveMQErrorType int

const (
	ActiveMQErrorAuth    ActiveMQErrorType = iota // 认证错误 - 密码错误，不重试
	ActiveMQErrorNetwork                           // 网络错误 - 连接问题，可重试
	ActiveMQErrorUnknown                           // 未知错误
)

// ActiveMQTestResult ActiveMQ测试结果
type ActiveMQTestResult struct {
	Success   bool
	ErrorType ActiveMQErrorType
	Error     error
}

// isActiveMQNetworkError 判断是否为ActiveMQ网络错误
func isActiveMQNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// ActiveMQ网络错误关键词
	networkErrors := []string{
		"connection reset by peer",
		"connection refused",
		"timeout",
		"network unreachable",
		"broken pipe",
		"no route to host",
		"connection timed out",
		"i/o timeout",
		"connection aborted",
		"host is down",
		"dial tcp",
		"502 bad gateway",
		"503 service unavailable",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isActiveMQAuthError 判断是否为ActiveMQ认证错误
func isActiveMQAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// ActiveMQ认证错误关键词
	authErrors := []string{
		"authentication failed",
		"access denied",
		"invalid credentials",
		"login failed",
		"unauthorized",
		"403 forbidden",
		"security exception",
		"invalid user",
		"invalid password",
		"login incorrect",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyActiveMQError 分类ActiveMQ错误
func classifyActiveMQError(err error) ActiveMQErrorType {
	if err == nil {
		return ActiveMQErrorUnknown
	}
	
	if isActiveMQAuthError(err) {
		return ActiveMQErrorAuth
	}
	
	if isActiveMQNetworkError(err) {
		return ActiveMQErrorNetwork
	}
	
	return ActiveMQErrorUnknown
}

type ActiveMQPlugin struct {
	plugins.BasePlugin
}

func NewActiveMQPlugin() *ActiveMQPlugin {
	return &ActiveMQPlugin{
		BasePlugin: plugins.NewBasePlugin("activemq"),
	}
}



func (p *ActiveMQPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	// 如果禁用暴力破解，只做服务识别
	if common.DisableBrute {
		return p.identifyService(info)
	}

	// 生成测试凭据
	credentials := GenerateCredentials("activemq")
	if len(credentials) == 0 {
		// ActiveMQ默认凭据
		credentials = []Credential{
			{Username: "admin", Password: "admin"},
			{Username: "admin", Password: ""},
			{Username: "admin", Password: "password"},
			{Username: "activemq", Password: "activemq"},
			{Username: "activemq", Password: "admin"},
			{Username: "user", Password: "user"},
			{Username: "guest", Password: "guest"},
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *ActiveMQPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // ActiveMQ默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("ActiveMQ并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
	// 创建工作协程池
	credChan := make(chan Credential, len(credentials))
	resultChan := make(chan *ScanResult, concurrency)
	
	// 发送所有凭据到通道
	for _, cred := range credentials {
		credChan <- cred
	}
	close(credChan)

	// 启动worker协程
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for cred := range credChan {
				common.LogDebug(fmt.Sprintf("ActiveMQ测试凭据: %s %s:%s [Worker-%d]", target, cred.Username, cred.Password, workerID))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("ActiveMQ上下文取消: %s [Worker-%d]", target, workerID))
					return
				default:
				}

				// 带重试机制的凭据测试
				maxRetries := 3
				retryDelay := 1 * time.Second
				
				for attempt := 0; attempt < maxRetries; attempt++ {
					// 测试凭据
					result := p.testCredential(ctx, info, cred)
					
					if result.Success {
						// ActiveMQ认证成功
						common.LogDebug(fmt.Sprintf("ActiveMQ认证成功: %s %s:%s [Worker-%d]", target, cred.Username, cred.Password, workerID))
						// 记录成功发现弱密码
						common.LogSuccess(fmt.Sprintf("ActiveMQ %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "activemq",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if result.ErrorType == ActiveMQErrorAuth {
						// 认证错误，不重试
						common.LogDebug(fmt.Sprintf("ActiveMQ认证失败(密码错误): %s %s:%s [Worker-%d]", target, cred.Username, cred.Password, workerID))
						break
					} else if result.ErrorType == ActiveMQErrorNetwork {
						// 网络错误，可以重试
						if attempt < maxRetries-1 {
							common.LogDebug(fmt.Sprintf("ActiveMQ网络错误(重试 %d/%d): %s %s:%s, 错误: %v [Worker-%d]", attempt+1, maxRetries, target, cred.Username, cred.Password, result.Error, workerID))
							
							// 检查Context是否被取消
							select {
							case <-ctx.Done():
								common.LogDebug(fmt.Sprintf("ActiveMQ上下文取消(重试中): %s [Worker-%d]", target, workerID))
								return
							default:
								time.Sleep(retryDelay)
							}
						} else {
							common.LogDebug(fmt.Sprintf("ActiveMQ网络错误(最后一次失败): %s %s:%s, 错误: %v [Worker-%d]", target, cred.Username, cred.Password, result.Error, workerID))
						}
					} else {
						// 未知错误，不重试
						common.LogDebug(fmt.Sprintf("ActiveMQ未知错误: %s %s:%s, 错误: %v [Worker-%d]", target, cred.Username, cred.Password, result.Error, workerID))
						break
					}
				}
			}
			
			common.LogDebug(fmt.Sprintf("ActiveMQ Worker完成: %s [Worker-%d]", target, workerID))
		}(i)
	}

	// 等待所有worker完成或找到结果
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 等待第一个成功结果（早期返回）
	for result := range resultChan {
		if result.Success {
			common.LogDebug(fmt.Sprintf("ActiveMQ并发暴力破解成功结束: %s", target))
			return result
		}
	}

	common.LogDebug(fmt.Sprintf("ActiveMQ并发暴力破解完成: %s, 未发现弱密码", target))
	return &ScanResult{
		Success: false,
		Service: "activemq",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testCredential 测试单个凭据
func (p *ActiveMQPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *ActiveMQTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("ActiveMQ发包限制检查: %s 受限: %s", target, reason))
		return &ActiveMQTestResult{
			Success:   false,
			ErrorType: ActiveMQErrorNetwork,
			Error:     fmt.Errorf("发包受限: %s", reason),
		}
	}
	
	timeout := time.Duration(common.Timeout) * time.Second

	common.LogDebug(fmt.Sprintf("ActiveMQ尝试连接: %s", target))
	conn, err := common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ连接失败: %s, 错误: %v", target, err))
		// 分类错误类型
		errorType := classifyActiveMQError(err)
		return &ActiveMQTestResult{
			Success:   false,
			ErrorType: errorType,
			Error:     err,
		}
	}
	defer func() {
		common.LogDebug(fmt.Sprintf("ActiveMQ连接关闭: %s", target))
		conn.Close()
	}()

	common.LogDebug(fmt.Sprintf("ActiveMQ正在认证: %s %s:%s", target, cred.Username, cred.Password))
	success, err := p.authenticateSTOMP(conn, cred.Username, cred.Password)
	if success {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP认证成功: %s %s:%s", target, cred.Username, cred.Password))
		return &ActiveMQTestResult{
			Success:   true,
			ErrorType: ActiveMQErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	}
	
	if err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP认证失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
	}
	
	// 分类错误类型
	errorType := classifyActiveMQError(err)
	return &ActiveMQTestResult{
		Success:   false,
		ErrorType: errorType,
		Error:     err,
	}
}

// authenticateSTOMP 使用STOMP协议认证ActiveMQ
func (p *ActiveMQPlugin) authenticateSTOMP(conn net.Conn, username, password string) (bool, error) {
	timeout := time.Duration(common.Timeout) * time.Second

	stompConnect := fmt.Sprintf("CONNECT\naccept-version:1.0,1.1,1.2\nhost:/\nlogin:%s\npasscode:%s\n\n\x00",
		username, password)

	common.LogDebug(fmt.Sprintf("ActiveMQ发送STOMP CONNECT: %s:%s", username, password))
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(stompConnect)); err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP发送失败: %v", err))
		return false, fmt.Errorf("STOMP请求发送失败: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 1024)
	n, err := conn.Read(response)
	if err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP读取失败: %v", err))
		return false, fmt.Errorf("STOMP响应读取失败: %v", err)
	}
	if n == 0 {
		common.LogDebug("ActiveMQ STOMP无响应数据")
		return false, fmt.Errorf("STOMP无响应数据")
	}

	responseStr := string(response[:n])
	common.LogDebug(fmt.Sprintf("ActiveMQ STOMP响应: %q", responseStr))

	if strings.Contains(responseStr, "CONNECTED") {
		common.LogDebug("ActiveMQ STOMP连接成功")
		return true, nil
	} else if strings.Contains(responseStr, "ERROR") {
		// 提取错误信息
		errorMsg := "STOMP认证错误"
		if strings.Contains(responseStr, "Authentication failed") {
			errorMsg = "Authentication failed"
		} else if strings.Contains(responseStr, "Access denied") {
			errorMsg = "Access denied"
		} else if strings.Contains(responseStr, "Invalid credentials") {
			errorMsg = "Invalid credentials"
		}
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP错误: %s", errorMsg))
		return false, fmt.Errorf("%s", errorMsg)
	}

	common.LogDebug("ActiveMQ STOMP未知响应")
	return false, fmt.Errorf("STOMP未知响应格式")
}

// identifyService ActiveMQ服务识别
func (p *ActiveMQPlugin) identifyService(info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("ActiveMQ服务识别开始: %s", target))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("ActiveMQ服务识别受限: %s, 原因: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "activemq",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}
	
	timeout := time.Duration(common.Timeout) * time.Second

	common.LogDebug(fmt.Sprintf("ActiveMQ服务识别连接: %s", target))
	conn, err := common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ服务识别连接失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "activemq",
			Error:   err,
		}
	}
	defer func() {
		common.LogDebug(fmt.Sprintf("ActiveMQ服务识别连接关闭: %s", target))
		conn.Close()
	}()

	stompConnect := "CONNECT\naccept-version:1.0,1.1,1.2\nhost:/\n\n\x00"
	
	common.LogDebug(fmt.Sprintf("ActiveMQ发送STOMP识别请求: %s", target))
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(stompConnect)); err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP识别发送失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "activemq",
			Error:   fmt.Errorf("无法发送STOMP请求: %v", err),
		}
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 512)
	n, err := conn.Read(response)
	if err != nil {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP识别读取失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "activemq",
			Error:   fmt.Errorf("无法读取响应: %v", err),
		}
	}
	if n == 0 {
		common.LogDebug(fmt.Sprintf("ActiveMQ STOMP识别无数据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "activemq",
			Error:   fmt.Errorf("无响应数据"),
		}
	}

	responseStr := string(response[:n])
	common.LogDebug(fmt.Sprintf("ActiveMQ STOMP识别响应: %s %q", target, responseStr))

	if strings.Contains(responseStr, "CONNECTED") || strings.Contains(responseStr, "ERROR") {
		banner := "ActiveMQ STOMP"
		if strings.Contains(responseStr, "server:") {
			// 提取服务器信息
			lines := strings.Split(responseStr, "\n")
			for _, line := range lines {
				if strings.HasPrefix(line, "server:") {
					banner = strings.TrimSpace(strings.TrimPrefix(line, "server:"))
					break
				}
			}
		}
		
		common.LogDebug(fmt.Sprintf("ActiveMQ服务识别成功: %s, Banner: %s", target, banner))
		common.LogSuccess(fmt.Sprintf("ActiveMQ %s %s", target, banner))
		
		return &ScanResult{
			Success: true,
			Service: "activemq",
			Banner:  banner,
		}
	}

	common.LogDebug(fmt.Sprintf("ActiveMQ服务识别失败: %s, 不是STOMP协议", target))
	return &ScanResult{
		Success: false,
		Service: "activemq",
		Error:   fmt.Errorf("无法识别为ActiveMQ STOMP服务"),
	}
}


func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("activemq", func() Plugin {
		return NewActiveMQPlugin()
	}, []int{61613, 61614, 61616, 61617, 61618, 8161})
}