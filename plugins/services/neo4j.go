package services

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// Neo4jErrorType Neo4j错误分类
type Neo4jErrorType int

const (
	Neo4jErrorAuth    Neo4jErrorType = iota // 认证错误 - 密码错误，不重试
	Neo4jErrorNetwork                       // 网络错误 - 连接问题，可重试
	Neo4jErrorUnknown                       // 未知错误
)

// Neo4jTestResult Neo4j测试结果
type Neo4jTestResult struct {
	Client    *http.Client
	ErrorType Neo4jErrorType
	Error     error
}

// isNeo4jNetworkError 判断是否为Neo4j网络错误
func isNeo4jNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Neo4j网络错误关键词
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

// isNeo4jAuthError 判断是否为Neo4j认证错误
func isNeo4jAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Neo4j认证错误关键词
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
		"401 unauthorized",
		"403 forbidden",
		"password incorrect",
		"invalid login",
		"authentication error",
		"permission denied",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyNeo4jError 分类Neo4j错误
func classifyNeo4jError(err error) Neo4jErrorType {
	if err == nil {
		return Neo4jErrorUnknown
	}
	
	if isNeo4jAuthError(err) {
		return Neo4jErrorAuth
	}
	
	if isNeo4jNetworkError(err) {
		return Neo4jErrorNetwork
	}
	
	return Neo4jErrorUnknown
}

type Neo4jPlugin struct {
	plugins.BasePlugin
}

func NewNeo4jPlugin() *Neo4jPlugin {
	return &Neo4jPlugin{
		BasePlugin: plugins.NewBasePlugin("neo4j"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *Neo4jPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，Neo4j默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // Neo4j默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("Neo4j并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("Neo4j测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Neo4j上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "neo4j", 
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
						// Neo4j认证成功
						common.LogDebug(fmt.Sprintf("Neo4j认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("Neo4j %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "neo4j",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == Neo4jErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("Neo4j认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == Neo4jErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("Neo4j网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("Neo4j上下文取消，停止重试: %s", target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "neo4j",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("Neo4j网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("Neo4j未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Neo4j worker完成: %s", target))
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
				Service: "neo4j",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("Neo4j暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "neo4j",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *Neo4jPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("Neo4j暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	common.LogDebug(fmt.Sprintf("Neo4j开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("Neo4j %s 未授权访问", target))
		return result
	}

	common.LogDebug(fmt.Sprintf("Neo4j开始生成凭据: %s", target))
	credentials := GenerateCredentials("neo4j")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("Neo4j没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "neo4j",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("Neo4j开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


func (p *Neo4jPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Neo4j未授权检测 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Neo4j未授权检测被发包限制阻止: %s", target))
		return nil
	}
	
	common.LogDebug(fmt.Sprintf("Neo4j开始未授权访问检测: %s", target))
	
	baseURL := fmt.Sprintf("http://%s:%s", info.Host, info.Ports)
	
	client := &http.Client{
		Timeout: time.Duration(common.Timeout) * time.Second,
	}

	common.LogDebug(fmt.Sprintf("Neo4j创建未授权访问请求: %s", target))
	req, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/db/data/", nil)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Neo4j创建未授权访问请求失败: %s, 错误: %v", target, err))
		return nil
	}

	common.LogDebug(fmt.Sprintf("Neo4j发送未授权访问请求: %s", target))
	resp, err := client.Do(req)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Neo4j未授权访问请求失败: %s, 错误: %v", target, err))
		return nil
	}
	common.IncrementTCPSuccessPacketCount()
	defer resp.Body.Close()

	common.LogDebug(fmt.Sprintf("Neo4j未授权访问响应状态码: %s, 状态: %d", target, resp.StatusCode))

	if resp.StatusCode == 200 {
		common.LogDebug(fmt.Sprintf("Neo4j检测到未授权访问: %s", target))
		return &ScanResult{
			Success: true,
			Service: "neo4j",
			Banner:  "未授权访问",
		}
	}

	common.LogDebug(fmt.Sprintf("Neo4j未授权访问检测失败: %s", target))
	return nil
}

// testCredential 测试Neo4j凭据，返回详细结果用于并发处理
func (p *Neo4jPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *Neo4jTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Neo4j连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Neo4j发包限制阻止连接: %s", target))
		return &Neo4jTestResult{
			Client:    nil,
			ErrorType: Neo4jErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("Neo4j开始连接: %s %s:%s", target, cred.Username, cred.Password))
	
	baseURL := fmt.Sprintf("http://%s:%s", info.Host, info.Ports)
	
	client := &http.Client{
		Timeout: time.Duration(common.Timeout) * time.Second,
	}

	common.LogDebug(fmt.Sprintf("Neo4j创建HTTP请求: %s", target))
	req, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/user/neo4j", nil)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Neo4j创建请求失败: %s, 错误: %v", target, err))
		errorType := classifyNeo4jError(err)
		return &Neo4jTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	req.SetBasicAuth(cred.Username, cred.Password)
	req.Header.Set("Content-Type", "application/json")

	common.LogDebug(fmt.Sprintf("Neo4j发送HTTP请求: %s", target))
	resp, err := client.Do(req)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Neo4j HTTP请求失败: %s, 错误: %v", target, err))
		errorType := classifyNeo4jError(err)
		return &Neo4jTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer resp.Body.Close()

	common.LogDebug(fmt.Sprintf("Neo4j HTTP响应状态码: %s, 状态: %d", target, resp.StatusCode))

	if resp.StatusCode == 200 {
		common.LogDebug(fmt.Sprintf("Neo4j认证成功: %s", target))
		return &Neo4jTestResult{
			Client:    client,
			ErrorType: Neo4jErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	} else if resp.StatusCode == 401 || resp.StatusCode == 403 {
		// 认证失败
		common.LogDebug(fmt.Sprintf("Neo4j认证失败(状态码 %d): %s", resp.StatusCode, target))
		return &Neo4jTestResult{
			Client:    nil,
			ErrorType: Neo4jErrorAuth,
			Error:     fmt.Errorf("认证失败，状态码: %d", resp.StatusCode),
		}
	} else {
		// 其他错误
		common.LogDebug(fmt.Sprintf("Neo4j未知错误(状态码 %d): %s", resp.StatusCode, target))
		return &Neo4jTestResult{
			Client:    nil,
			ErrorType: Neo4jErrorUnknown,
			Error:     fmt.Errorf("未知错误，状态码: %d", resp.StatusCode),
		}
	}
}







func (p *Neo4jPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("Neo4j开始服务识别: %s", target))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Neo4j识别 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Neo4j服务识别被发包限制阻止: %s", target))
		return &ScanResult{
			Success: false,
			Service: "neo4j",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}
	
	baseURL := fmt.Sprintf("http://%s:%s", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(common.Timeout) * time.Second,
	}

	common.LogDebug(fmt.Sprintf("Neo4j创建服务识别请求: %s", target))
	req, err := http.NewRequestWithContext(ctx, "GET", baseURL, nil)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Neo4j创建服务识别请求失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "neo4j",
			Error:   err,
		}
	}

	common.LogDebug(fmt.Sprintf("Neo4j发送服务识别请求: %s", target))
	resp, err := client.Do(req)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Neo4j服务识别请求失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "neo4j",
			Error:   err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer resp.Body.Close()

	common.LogDebug(fmt.Sprintf("Neo4j服务识别响应状态码: %s, 状态: %d", target, resp.StatusCode))

	var banner string
	serverHeader := resp.Header.Get("Server")
	common.LogDebug(fmt.Sprintf("Neo4j检查Server头: %s, 值: %s", target, serverHeader))
	
	if serverHeader != "" && strings.Contains(strings.ToLower(serverHeader), "neo4j") {
		banner = "Neo4j"
		common.LogDebug(fmt.Sprintf("Neo4j通过Server头识别为服务: %s", target))
	} else if resp.StatusCode == 200 || resp.StatusCode == 401 {
		common.LogDebug(fmt.Sprintf("Neo4j读取响应体进行识别: %s", target))
		body, _ := io.ReadAll(resp.Body)
		if strings.Contains(strings.ToLower(string(body)), "neo4j") {
			banner = "Neo4j"
			common.LogDebug(fmt.Sprintf("Neo4j通过响应体识别为服务: %s", target))
		} else {
			banner = "Neo4j"
			common.LogDebug(fmt.Sprintf("Neo4j默认识别为服务: %s", target))
		}
	} else {
		common.LogDebug(fmt.Sprintf("Neo4j无法识别为服务: %s, 状态码: %d", target, resp.StatusCode))
		return &ScanResult{
			Success: false,
			Service: "neo4j",
			Error:   fmt.Errorf("无法识别为Neo4j服务"),
		}
	}

	common.LogDebug(fmt.Sprintf("Neo4j服务识别成功: %s", target))
	common.LogSuccess(fmt.Sprintf("Neo4j %s %s", target, banner))

	return &ScanResult{
		Success: true,
		Service: "neo4j",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("neo4j", func() Plugin {
		return NewNeo4jPlugin()
	}, []int{7474, 7687, 7473})
}