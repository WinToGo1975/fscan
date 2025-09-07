package services

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// RedisErrorType Redis错误类型
type RedisErrorType int

const (
	RedisErrorAuth    RedisErrorType = iota // 认证错误 - 密码错误，不重试
	RedisErrorNetwork                       // 网络错误 - 连接问题，可重试
	RedisErrorUnknown                       // 未知错误
)

// RedisTestResult Redis凭据测试结果
type RedisTestResult struct {
	Conn      net.Conn
	ErrorType RedisErrorType
	Error     error
}

// RedisPlugin Redis数据库扫描和利用插件 - 包含文件写入利用功能
type RedisPlugin struct {
	plugins.BasePlugin
}

// NewRedisPlugin 创建Redis插件
func NewRedisPlugin() *RedisPlugin {
	return &RedisPlugin{
		BasePlugin: plugins.NewBasePlugin("redis"),
	}
}



// Scan 执行Redis扫描 - 未授权访问检测和弱密码检测
func (p *RedisPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 如果禁用暴力破解，只做服务识别
	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	// 首先检查未授权访问
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(i18n.GetText("redis_unauth_success", target))
		return result
	}

	// 生成测试凭据
	credentials := GenerateCredentials("redis")
	if len(credentials) == 0 {
		// Redis默认凭据
		credentials = []Credential{
			{Username: "", Password: ""},
			{Username: "", Password: "redis"},
			{Username: "", Password: "password"},
			{Username: "", Password: "123456"},
			{Username: "", Password: "admin"},
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


// testUnauthorizedAccess 测试未授权访问
func (p *RedisPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	// 尝试无密码连接
	emptyCred := Credential{Username: "", Password: ""}
	
	if result := p.testCredential(ctx, info, emptyCred); result.Conn != nil {
		result.Conn.Close()
		return &ScanResult{
			Success: true,
			Service: "redis",
			Banner:  "未授权访问",
		}
	}

	return nil
}

// testCredential 测试单个凭据 - 返回RedisTestResult结构体
func (p *RedisPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *RedisTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	// 使用Context控制超时的连接
	type connResult struct {
		conn net.Conn
		err  error
	}

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("Redis发包限制阻止连接: %s", target))
		return &RedisTestResult{
			Conn:      nil,
			ErrorType: RedisErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	connChan := make(chan connResult, 1)

	go func() {
		// 建立TCP连接
		conn, err := net.DialTimeout("tcp", target, timeout)
		if err != nil {
			// 计数TCP连接失败包
			common.IncrementTCPFailedPacketCount()
			connChan <- connResult{nil, err}
			return
		}
		
		// 计数TCP连接成功包
		common.IncrementTCPSuccessPacketCount()

		// 如果有密码，进行认证
		if cred.Password != "" {
			authCmd := fmt.Sprintf("AUTH %s\r\n", cred.Password)
			
			conn.SetWriteDeadline(time.Now().Add(timeout))
			if _, err := conn.Write([]byte(authCmd)); err != nil {
				conn.Close()
				connChan <- connResult{nil, err}
				return
			}

			conn.SetReadDeadline(time.Now().Add(timeout))
			response := make([]byte, 512)
			n, err := conn.Read(response)
			if err != nil {
				conn.Close()
				connChan <- connResult{nil, err}
				return
			}
			
			responseStr := string(response[:n])
			if !strings.Contains(responseStr, "+OK") {
				conn.Close()
				// 检查是否为认证错误
				if strings.Contains(responseStr, "WRONGPASS") || 
				   strings.Contains(responseStr, "invalid password") ||
				   strings.Contains(responseStr, "ERR AUTH") ||
				   strings.Contains(responseStr, "NOAUTH") {
					connChan <- connResult{nil, fmt.Errorf("Redis认证失败: %s", strings.TrimSpace(responseStr))}
				} else {
					connChan <- connResult{nil, fmt.Errorf("Redis认证响应异常: %s", strings.TrimSpace(responseStr))}
				}
				return
			}
		}

		// 发送PING命令测试连接
		pingCmd := "PING\r\n"
		conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte(pingCmd)); err != nil {
			conn.Close()
			connChan <- connResult{nil, err}
			return
		}

		conn.SetReadDeadline(time.Now().Add(timeout))
		response := make([]byte, 512)
		n, err := conn.Read(response)
		if err != nil {
			conn.Close()
			connChan <- connResult{nil, err}
			return
		}
		
		responseStr := string(response[:n])
		if !strings.Contains(responseStr, "PONG") {
			conn.Close()
			connChan <- connResult{nil, fmt.Errorf("Redis PING测试失败: %s", strings.TrimSpace(responseStr))}
			return
		}

		connChan <- connResult{conn, nil}
	}()

	// 等待连接结果或超时
	select {
	case result := <-connChan:
		if result.err != nil {
			common.LogDebug(fmt.Sprintf("Redis连接失败: %s, 错误: %v", target, result.err))
			// 分类错误类型
			errorType := classifyRedisError(result.err)
			return &RedisTestResult{
				Conn:      nil,
				ErrorType: errorType,
				Error:     result.err,
			}
		}
		common.LogDebug(fmt.Sprintf("Redis连接成功: %s", target))
		return &RedisTestResult{
			Conn:      result.conn,
			ErrorType: RedisErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	case <-ctx.Done():
		common.LogDebug(fmt.Sprintf("Redis连接超时: %s", target))
		return &RedisTestResult{
			Conn:      nil,
			ErrorType: RedisErrorNetwork,
			Error:     ctx.Err(),
		}
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *RedisPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // 默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("Redis并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("Redis测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Redis上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "redis", 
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
					result := p.testCredential(ctx, info, cred)
					
					if result.Conn != nil {
						// Redis认证成功，关闭连接
						result.Conn.Close()
						
						common.LogDebug(fmt.Sprintf("Redis认证成功: %s %s:%s", target, cred.Username, cred.Password))
						// 记录成功发现弱密码
						common.LogSuccess(i18n.GetText("redis_scan_success", target, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "redis",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if result.ErrorType == RedisErrorAuth {
						// 认证错误，不重试
						common.LogDebug(fmt.Sprintf("Redis认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
						break
					} else if result.ErrorType == RedisErrorNetwork {
						// 网络错误，可以重试
						if attempt < maxRetries-1 {
							common.LogDebug(fmt.Sprintf("Redis网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, result.Error))
							
							// 检查Context是否被取消
							select {
							case <-ctx.Done():
								common.LogDebug(fmt.Sprintf("Redis上下文取消，停止重试: %s", target))
								resultChan <- &ScanResult{
									Success: false,
									Service: "redis",
									Error:   ctx.Err(),
								}
								return
							case <-time.After(retryDelay):
								// 继续下次重试
							}
						} else {
							// 重试次数用完
							common.LogDebug(fmt.Sprintf("Redis网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						}
					} else {
						// 未知错误，不重试
						common.LogDebug(fmt.Sprintf("Redis未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						break
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Redis worker完成: %s", target))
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
				Service: "redis",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("Redis暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "redis",
		Error:   fmt.Errorf("未发现弱密码或未授权访问"),
	}
}

// getRedisInfo 获取Redis服务器信息
func (p *RedisPlugin) getRedisInfo(conn net.Conn) string {
	timeout := time.Duration(common.Timeout) * time.Second
	
	// 发送INFO命令
	infoCmd := "INFO server\r\n"
	
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(infoCmd)); err != nil {
		return ""
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 2048)
	n, err := conn.Read(response)
	if err != nil {
		return ""
	}

	responseStr := string(response[:n])
	lines := strings.Split(responseStr, "\r\n")
	
	var info strings.Builder
	for _, line := range lines {
		if strings.HasPrefix(line, "redis_version:") ||
		   strings.HasPrefix(line, "redis_mode:") ||
		   strings.HasPrefix(line, "os:") ||
		   strings.HasPrefix(line, "arch_bits:") {
			info.WriteString(line + "\n")
		}
	}

	return info.String()
}

// getRedisKeys 获取Redis键列表
func (p *RedisPlugin) getRedisKeys(conn net.Conn) []string {
	timeout := time.Duration(common.Timeout) * time.Second
	
	// 发送KEYS命令获取所有键
	keysCmd := "KEYS *\r\n"
	
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(keysCmd)); err != nil {
		return nil
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response, err := io.ReadAll(conn)
	if err != nil {
		return nil
	}

	responseStr := string(response)
	lines := strings.Split(responseStr, "\r\n")
	
	var keys []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "*") && !strings.HasPrefix(line, "$") && line != "+OK" {
			keys = append(keys, line)
		}
	}

	return keys
}

// getKeyValue 获取键的值
func (p *RedisPlugin) getKeyValue(conn net.Conn, key string) string {
	timeout := time.Duration(common.Timeout) * time.Second
	
	// 发送GET命令
	getCmd := fmt.Sprintf("GET %s\r\n", key)
	
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(getCmd)); err != nil {
		return "[error]"
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 512)
	n, err := conn.Read(response)
	if err != nil {
		return "[error]"
	}

	responseStr := string(response[:n])
	lines := strings.Split(responseStr, "\r\n")
	
	if len(lines) > 1 && lines[1] != "" {
		if len(lines[1]) > 50 {
			return lines[1][:50] + "..."
		}
		return lines[1]
	}

	return "[empty]"
}

// getRedisConfig 获取Redis配置信息
func (p *RedisPlugin) getRedisConfig(conn net.Conn) string {
	timeout := time.Duration(common.Timeout) * time.Second
	
	// 获取关键配置
	configs := []string{"dir", "dbfilename", "save", "requirepass"}
	var result strings.Builder
	
	for _, config := range configs {
		configCmd := fmt.Sprintf("CONFIG GET %s\r\n", config)
		
		conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte(configCmd)); err != nil {
			continue
		}

		conn.SetReadDeadline(time.Now().Add(timeout))
		response := make([]byte, 1024)
		n, err := conn.Read(response)
		if err != nil {
			continue
		}

		responseStr := string(response[:n])
		lines := strings.Split(responseStr, "\r\n")
		
		if len(lines) > 3 && lines[3] != "" {
			result.WriteString(fmt.Sprintf("%s: %s\n", config, lines[3]))
		}
	}

	return result.String()
}

// testFileWrite 测试文件写入功能
func (p *RedisPlugin) testFileWrite(conn net.Conn) string {
	timeout := time.Duration(common.Timeout) * time.Second
	
	// 尝试设置一个测试键
	setCmd := "SET fscan_test \"FScan Security Test\"\r\n"
	
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(setCmd)); err != nil {
		return "❌ 无写权限: " + err.Error()
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 512)
	n, err := conn.Read(response)
	if err != nil || !strings.Contains(string(response[:n]), "OK") {
		return "❌ 设置键值失败"
	}

	// 删除测试键
	delCmd := "DEL fscan_test\r\n"
	conn.SetWriteDeadline(time.Now().Add(timeout))
	conn.Write([]byte(delCmd))

	return "✅ 具有读写权限，可进行文件写入利用"
}

// identifyService 服务识别 - 检测Redis服务
func (p *RedisPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Redis服务识别 %s 受限: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "redis",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	// 尝试连接Redis服务
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		// 计数TCP连接失败包
		common.IncrementTCPFailedPacketCount()
		return &ScanResult{
			Success: false,
			Service: "redis",
			Error:   err,
		}
	}
	defer conn.Close()
	
	// 计数TCP连接成功包
	common.IncrementTCPSuccessPacketCount()

	// 发送PING命令识别
	pingCmd := "PING\r\n"
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(pingCmd)); err != nil {
		return &ScanResult{
			Success: false,
			Service: "redis",
			Error:   err,
		}
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 512)
	n, err := conn.Read(response)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "redis",
			Error:   err,
		}
	}

	responseStr := string(response[:n])
	var banner string
	
	if strings.Contains(responseStr, "PONG") {
		banner = "Redis服务 (PONG响应)"
	} else if strings.Contains(responseStr, "-NOAUTH") {
		banner = "Redis服务 (需要认证)"
	} else if strings.Contains(responseStr, "-ERR") {
		banner = "Redis服务 (协议响应)"
	} else {
		banner = "Redis服务"
	}

	common.LogSuccess(i18n.GetText("redis_service_identified", target, banner))

	return &ScanResult{
		Success: true,
		Service: "redis",
		Banner:  banner,
	}
}

// isRedisAuthError 检查是否为Redis认证错误
func isRedisAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Redis认证错误特征
	authErrors := []string{
		"wrongpass",
		"invalid password",
		"err auth",
		"noauth authentication required",
		"err auth called without any password configured",
		"认证失败",
	}
	
	for _, authErr := range authErrors {
		if strings.Contains(errStr, authErr) {
			return true
		}
	}
	
	return false
}

// isRedisNetworkError 检查是否为Redis网络错误
func isRedisNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// 网络连接错误特征
	networkErrors := []string{
		"connection refused",
		"timeout",
		"connection reset by peer",
		"broken pipe",
		"dial tcp",
		"network is unreachable",
		"no route to host",
		"connection timed out",
		"i/o timeout",
	}
	
	for _, netErr := range networkErrors {
		if strings.Contains(errStr, netErr) {
			return true
		}
	}
	
	return false
}

// classifyRedisError 分类Redis错误
func classifyRedisError(err error) RedisErrorType {
	if err == nil {
		return RedisErrorUnknown
	}
	
	if isRedisAuthError(err) {
		return RedisErrorAuth
	}
	
	if isRedisNetworkError(err) {
		return RedisErrorNetwork
	}
	
	return RedisErrorUnknown
}

// init 自动注册插件
func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("redis", func() Plugin {
		return NewRedisPlugin()
	}, []int{6379, 6380, 6381, 16379, 26379})
}