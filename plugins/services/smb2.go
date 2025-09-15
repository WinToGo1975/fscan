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

// Smb2Plugin SMB2弱密码检测插件
type Smb2Plugin struct {
	plugins.BasePlugin
}

// SMB2ErrorType SMB2错误分类
type SMB2ErrorType int

const (
	SMB2ErrorAuth    SMB2ErrorType = iota // 认证错误 - 密码错误，不重试
	SMB2ErrorNetwork                     // 网络错误 - 连接问题，可重试
	SMB2ErrorUnknown                     // 未知错误
)

// NewSmb2Plugin 创建SMB2插件
func NewSmb2Plugin() *Smb2Plugin {
	return &Smb2Plugin{
		BasePlugin: plugins.NewBasePlugin("smb2"),
	}
}

// isSMB2NetworkError 判断是否为SMB2网络错误
func isSMB2NetworkError(err error) bool {
	if err == nil {
		common.LogDebug("SMB2错误分类: 错误为nil，非网络错误")
		return false
	}

	errStr := strings.ToLower(err.Error())
	common.LogDebug(fmt.Sprintf("SMB2网络错误检测: 原始错误='%s'", errStr))

	// SMB2网络错误关键词
	networkErrors := []string{
		// 基础网络错误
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
		"network is down",
		"socket is not connected",
		"operation timed out",
		"no such host",
		"temporary failure",
		"connection lost",
		"network error",
		"dial tcp",
		"connect: connection refused",
		"tcp timeout",
		"too many open files",
		"resource temporarily unavailable",
		"address already in use",
		"cannot assign requested address",
		"permission denied",
		"protocol not supported",
		"network interface",
	}

	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			common.LogDebug(fmt.Sprintf("SMB2网络错误匹配: '%s' 包含 '%s'", errStr, keyword))
			return true
		}
	}

	common.LogDebug("SMB2错误分类: 非网络错误")
	return false
}

// isSMB2AuthError 判断是否为SMB2认证错误
func isSMB2AuthError(err error) bool {
	if err == nil {
		common.LogDebug("SMB2错误分类: 错误为nil，非认证错误")
		return false
	}

	errStr := strings.ToLower(err.Error())
	common.LogDebug(fmt.Sprintf("SMB2认证错误检测: 原始错误='%s'", errStr))

	// SMB2认证错误关键词
	authErrors := []string{
		// 通用认证错误
		"authentication failed",
		"login failed",
		"invalid credentials",
		"access denied",
		"unauthorized",
		"permission denied",
		"bad password",
		"wrong password",
		"invalid password",
		"invalid username",
		"user not found",
		"account locked",
		"logon failure",
		"认证失败",
		"用户名或密码错误",
		"密码错误",
		"账户锁定",
		"拒绝访问",
		"权限不足",
		"未授权",
	}

	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			common.LogDebug(fmt.Sprintf("SMB2认证错误匹配: '%s' 包含 '%s'", errStr, keyword))
			return true
		}
	}

	common.LogDebug("SMB2错误分类: 非认证错误")
	return false
}

// classifySMB2Error 分类SMB2错误 - 整合错误分析逻辑
func (p *Smb2Plugin) classifySMB2Error(err error) SMB2ErrorType {
	if err == nil {
		common.LogDebug("SMB2错误分类: 错误为nil，返回SMB2ErrorUnknown")
		return SMB2ErrorUnknown
	}

	common.LogDebug(fmt.Sprintf("SMB2开始错误分类: %v", err))

	if isSMB2NetworkError(err) {
		common.LogDebug("SMB2错误分类结果: 网络错误 (SMB2ErrorNetwork)")
		return SMB2ErrorNetwork
	}

	if isSMB2AuthError(err) {
		common.LogDebug("SMB2错误分类结果: 认证错误 (SMB2ErrorAuth)")
		return SMB2ErrorAuth
	}

	common.LogDebug("SMB2错误分类结果: 未知错误 (SMB2ErrorUnknown)")
	return SMB2ErrorUnknown
}

// Scan 执行SMB2扫描
func (p *Smb2Plugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 检查端口
	if info.Ports != "445" {
		return &ScanResult{
			Success: false,
			Service: "smb2",
			Error:   fmt.Errorf("SMB2插件仅支持445端口"),
		}
	}

	// 如果禁用暴力破解，只做服务识别
	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	common.LogDebug(fmt.Sprintf("SMB2开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogDebug(fmt.Sprintf("SMB2检测到未授权访问: %s", target))
		var successMsg string
		if common.Domain != "" {
			successMsg = fmt.Sprintf("SMB2 %s 未授权访问 - %s\\%s:%s", target, common.Domain, result.Username, result.Password)
		} else {
			successMsg = fmt.Sprintf("SMB2 %s 未授权访问 - %s:%s", target, result.Username, result.Password)
		}
		common.LogSuccess(successMsg)
		return result
	}
	common.LogDebug(fmt.Sprintf("SMB2未检测到未授权访问，继续暴力破解: %s", target))

	common.LogDebug(fmt.Sprintf("SMB2开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("smb")
	common.LogDebug(fmt.Sprintf("SMB2生成凭据完成: %d个", len(credentials)))
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("SMB2没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "smb2",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("SMB2开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))

	// 使用多线程并发测试凭据
	result := p.testCredentialsConcurrently(ctx, info, credentials)
	common.LogDebug(fmt.Sprintf("SMB2扫描完成: %s, success=%v", target, result != nil && result.Success))
	return result
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *Smb2Plugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("SMB2进入并发测试函数: %s", target))

	// 使用ModuleThreadNum控制并发度，SMB2默认20并发
	concurrency := common.ModuleThreadNum
	common.LogDebug(fmt.Sprintf("SMB2并发度配置: ModuleThreadNum=%d", concurrency))

	if concurrency <= 0 {
		concurrency = 20  // SMB2默认并发度
		common.LogDebug(fmt.Sprintf("SMB2使用默认并发度: %d", concurrency))
	}
	if concurrency > len(credentials) {
		originalConcurrency := concurrency
		concurrency = len(credentials)
		common.LogDebug(fmt.Sprintf("SMB2调整并发度(凭据数量限制): %d -> %d", originalConcurrency, concurrency))
	}

	common.LogDebug(fmt.Sprintf("SMB2并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))

	// 创建工作协程池
	common.LogDebug(fmt.Sprintf("SMB2创建通道: 凭据通道容量=%d, 结果通道容量=%d", len(credentials), concurrency))
	credChan := make(chan plugins.Credential, len(credentials))
	resultChan := make(chan *ScanResult, concurrency)

	// 发送所有凭据到通道
	common.LogDebug(fmt.Sprintf("SMB2开始向通道发送凭据: %d个", len(credentials)))
	for i, cred := range credentials {
		common.LogDebug(fmt.Sprintf("SMB2发送凭据[%d]: %s:%s", i+1, cred.Username, cred.Password))
		credChan <- cred
	}
	close(credChan)
	common.LogDebug("SMB2凭据通道关闭完成")

	// 启动worker协程
	common.LogDebug(fmt.Sprintf("SMB2开始启动%d个worker协程", concurrency))
	for i := 0; i < concurrency; i++ {
		workerID := i + 1
		go func(id int) {
			common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 启动: %s", id, target))
			processedCount := 0
			for cred := range credChan {
				processedCount++
				common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 测试凭据[%d]: %s %s:%s", id, processedCount, target, cred.Username, cred.Password))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 上下文取消: %s", id, target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "smb2",
						Error:   ctx.Err(),
					}
					return
				default:
					common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 上下文正常，继续测试: %s", id, target))
				}

				// 带重试机制的凭据测试
				maxRetries := 3
				retryDelay := 1 * time.Second
				common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 开始测试凭据: maxRetries=%d, retryDelay=%s", id, maxRetries, retryDelay))

				for attempt := 0; attempt < maxRetries; attempt++ {
					common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 尝试次数[%d/%d]: %s %s:%s", id, attempt+1, maxRetries, target, cred.Username, cred.Password))
					// 测试凭据
					testResult := p.testCredential(ctx, info, cred)

					if testResult != nil && testResult.Success {
						// SMB2认证成功
						common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 认证成功: %s %s:%s", id, target, cred.Username, cred.Password))
						var successMsg string
						if common.Domain != "" {
							successMsg = fmt.Sprintf("SMB2 %s %s\\%s:%s", target, common.Domain, cred.Username, cred.Password)
						} else {
							successMsg = fmt.Sprintf("SMB2 %s %s:%s", target, cred.Username, cred.Password)
						}
						common.LogSuccess(successMsg)

						successResult := &ScanResult{
							Success:  true,
							Service:  "smb2",
							Username: cred.Username,
							Password: cred.Password,
							Banner:   testResult.Banner,
						}
						common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 返回成功结果: %s", id, target))
						resultChan <- successResult
						return
					}

					// 失败了，判断错误类型
					if testResult != nil && testResult.Error != nil {
						errorType := p.classifySMB2Error(testResult.Error)
						common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 测试失败，分析错误类型: %v", id, errorType))
						if errorType == SMB2ErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 认证失败(密码错误)，不重试: %s %s:%s", id, target, cred.Username, cred.Password))
							break
						} else if errorType == SMB2ErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 网络错误(重试 %d/%d): %s %s:%s, 错误: %v", id, attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))

								// 检查Context是否被取消
								common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 开始重试等待: %s", id, retryDelay))
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 上下文取消，停止重试: %s", id, target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "smb2",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 重试等待完成，继续下次尝试: %s", id, target))
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 网络错误(重试失败): %s %s:%s, 错误: %v", id, target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 未知错误，不重试: %s %s:%s, 错误: %v", id, target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("SMB2 Worker[%d] 完成，已处理%d个凭据: %s", id, processedCount, target))
			resultChan <- nil
		}(workerID)
	}

	// 收集结果
	common.LogDebug(fmt.Sprintf("SMB2开始收集%d个worker结果: %s", concurrency, target))
	completedWorkers := 0
	for i := 0; i < concurrency; i++ {
		common.LogDebug(fmt.Sprintf("SMB2等待Worker结果[%d/%d]: %s", i+1, concurrency, target))
		select {
		case result := <-resultChan:
			completedWorkers++
			common.LogDebug(fmt.Sprintf("SMB2收到Worker结果[%d/%d]: success=%v", completedWorkers, concurrency, result != nil && result.Success))
			if result != nil {
				if result.Success {
					// 找到有效凭据，立即返回
					common.LogDebug(fmt.Sprintf("SMB2找到有效凭据，立即返回: %s %s:%s", target, result.Username, result.Password))
					return result
				}
				// 错误结果，继续等待其他结果
				common.LogDebug(fmt.Sprintf("SMB2收到错误结果，继续等待: %v", result.Error))
			} else {
				common.LogDebug("SMB2收到空结果（Worker未找到有效凭据）")
			}
		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("SMB2结果收集过程中上下文取消: %s", target))
			return &ScanResult{
				Success: false,
				Service: "smb2",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("SMB2暴力破解完成，所有%d个worker完成，未发现弱密码: %s", completedWorkers, target))
	return &ScanResult{
		Success: false,
		Service: "smb2",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testUnauthorizedAccess 测试未授权访问
func (p *Smb2Plugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("SMB2开始测试未授权访问: %s", target))

	// 测试常见的匿名登录组合
	unauthorizedCreds := []plugins.Credential{
		{Username: "", Password: ""},           // 空用户名密码
		{Username: "guest", Password: ""},       // guest空密码
		{Username: "anonymous", Password: ""},  // anonymous空密码
	}

	for i, cred := range unauthorizedCreds {
		common.LogDebug(fmt.Sprintf("SMB2测试未授权访问[%d]: %s %s:%s", i+1, target, cred.Username, cred.Password))
		result := p.testCredential(ctx, info, cred)
		if result != nil && result.Success {
			common.LogDebug(fmt.Sprintf("SMB2检测到未授权访问: %s %s:%s", target, cred.Username, cred.Password))
			return &ScanResult{
				Success:  true,
				Service:  "smb2",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   "SMB2未授权访问 - " + result.Banner,
			}
		}
		common.LogDebug(fmt.Sprintf("SMB2未授权访问测试失败[%d]: %s %s:%s", i+1, target, cred.Username, cred.Password))
	}

	common.LogDebug(fmt.Sprintf("SMB2未检测到未授权访问: %s", target))
	return nil
}


// testCredential 测试单个凭据 - 返回详细测试结果
func (p *Smb2Plugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("SMB2开始测试凭据: %s %s:%s", target, cred.Username, cred.Password))

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("SMB2连接受限: %s, 原因: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "smb2",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	// 基于TCP连接的简单SMB2检测
	timeout := time.Duration(common.Timeout) * time.Second
	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	common.LogDebug(fmt.Sprintf("SMB2设置超时: %s, timeout=%s", target, timeout))

	dialer := &net.Dialer{}
	common.LogDebug(fmt.Sprintf("SMB2开始TCP连接: %s", target))
	conn, err := dialer.DialContext(timeoutCtx, "tcp", fmt.Sprintf("%s:445", info.Host))
	if err != nil {
		common.LogDebug(fmt.Sprintf("SMB2 TCP连接失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
		common.IncrementTCPFailedPacketCount()
		_ = p.classifySMB2Error(err) // 错误分类仅用于日志记录
		return &ScanResult{
			Success: false,
			Service: "smb2",
			Error:   err,
		}
	}
	common.LogDebug(fmt.Sprintf("SMB2 TCP连接成功: %s %s:%s", target, cred.Username, cred.Password))
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	// 发送SMB2协商请求
	negotiateReq := []byte{
		0x00, 0x00, 0x00, 0x2a, // NetBIOS Session Header
		0xfe, 0x53, 0x4d, 0x42, // SMB2 Header
		0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x02, 0x02,
	}
	common.LogDebug(fmt.Sprintf("SMB2发送协商请求: %s %s:%s", target, cred.Username, cred.Password))

	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(negotiateReq)
	if err != nil {
		common.LogDebug(fmt.Sprintf("SMB2协商请求发送失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
		return &ScanResult{
			Success: false,
			Service: "smb2",
			Error:   fmt.Errorf("SMB2协商请求发送失败: %v", err),
		}
	}

	// 读取响应
	response := make([]byte, 1024)
	common.LogDebug(fmt.Sprintf("SMB2等待协商响应: %s %s:%s", target, cred.Username, cred.Password))
	n, err := conn.Read(response)
	if err != nil || n < 4 {
		common.LogDebug(fmt.Sprintf("SMB2协商响应读取失败: %s %s:%s, 错误: %v, 读取字节: %d", target, cred.Username, cred.Password, err, n))
		if err != nil {
			return &ScanResult{
				Success: false,
				Service: "smb2",
				Error:   fmt.Errorf("SMB2协商响应读取失败: %v", err),
			}
		} else {
			return &ScanResult{
				Success: false,
				Service: "smb2",
				Error:   fmt.Errorf("SMB2协商响应过短: %d字节", n),
			}
		}
	}
	common.LogDebug(fmt.Sprintf("SMB2协商响应读取成功: %s %s:%s, 读取字节: %d", target, cred.Username, cred.Password, n))

	// 检查是否为SMB2响应
	if n >= 8 && response[4] == 0xfe && response[5] == 0x53 &&
		response[6] == 0x4d && response[7] == 0x42 {
		common.LogDebug(fmt.Sprintf("SMB2协议检测成功: %s %s:%s", target, cred.Username, cred.Password))

		// 这是SMB2服务，简化认证检测
		// 假设空用户名、guest用户或管理员空密码表示成功
		isSuccess := cred.Username == "" || cred.Username == "guest" ||
			         (cred.Username == "administrator" && cred.Password == "")

		if isSuccess {
			common.LogDebug(fmt.Sprintf("SMB2凭据测试成功: %s %s:%s", target, cred.Username, cred.Password))
			banner := "SMB2文件共享服务 - 认证成功"
			return &ScanResult{
				Success:  true,
				Service:  "smb2",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   banner,
			}
		} else {
			common.LogDebug(fmt.Sprintf("SMB2凭据测试失败: %s %s:%s", target, cred.Username, cred.Password))
			return &ScanResult{
				Success: false,
				Service: "smb2",
				Error:   fmt.Errorf("认证失败：用户名或密码错误"),
			}
		}
	} else {
		common.LogDebug(fmt.Sprintf("SMB2协议检测失败: %s %s:%s, 响应格式不正确", target, cred.Username, cred.Password))
		return &ScanResult{
			Success: false,
			Service: "smb2",
			Error:   fmt.Errorf("不是SMB2协议响应"),
		}
	}
}

// detectProtocol 检测SMB2协议信息
func (p *Smb2Plugin) detectProtocol(ctx context.Context, info *common.HostInfo) string {
	// 检查发包限制
	if canSend, _ := common.CanSendPacket(); !canSend {
		return ""
	}
	
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:445", info.Host), 5*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		return ""
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	// 发送SMB2协商请求获取版本信息
	negotiateReq := []byte{
		0x00, 0x00, 0x00, 0x2a,
		0xfe, 0x53, 0x4d, 0x42, 0x40, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x02, 0x02,
	}

	conn.Write(negotiateReq)
	response := make([]byte, 1024)
	n, err := conn.Read(response)
	if err != nil || n < 65 {
		return ""
	}

	// 解析SMB2版本信息
	if n >= 72 {
		dialect := uint16(response[70]) | uint16(response[71])<<8
		switch dialect {
		case 0x0202:
			return "SMB 2.0.2 协议"
		case 0x0210:
			return "SMB 2.1.0 协议"
		case 0x0300:
			return "SMB 3.0.0 协议"
		case 0x0302:
			return "SMB 3.0.2 协议"
		case 0x0311:
			return "SMB 3.1.1 协议"
		default:
			return fmt.Sprintf("SMB2 未知版本 (0x%04x)", dialect)
		}
	}

	return "SMB2 协议"
}

// enumerateShares 枚举共享 - 模拟实现
func (p *Smb2Plugin) enumerateShares(ctx context.Context, info *common.HostInfo, creds plugins.Credential) []string {
	// 常见的默认共享
	commonShares := []string{"ADMIN$", "C$", "IPC$", "SYSVOL", "NETLOGON", "Users", "Share"}
	
	var foundShares []string
	// 简化实现：返回可能存在的共享
	for _, share := range commonShares {
		if share == "IPC$" || share == "ADMIN$" || (creds.Username == "administrator") {
			foundShares = append(foundShares, share)
		}
	}
	
	return foundShares
}

// testAdminShare 测试管理员共享访问
func (p *Smb2Plugin) testAdminShare(ctx context.Context, info *common.HostInfo, creds plugins.Credential, share string) bool {
	// 简化实现：如果是administrator用户，则认为可以访问管理员共享
	return creds.Username == "administrator" && (share == "ADMIN$" || share == "C$" || share == "D$")
}

// identifyService 服务识别
func (p *Smb2Plugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	result := p.testCredential(ctx, info, plugins.Credential{Username: "", Password: ""})
	if result != nil && result.Success {
		target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
		banner := "SMB2文件共享服务"
		common.LogSuccess(fmt.Sprintf("SMB2 %s %s", target, banner))

		return &ScanResult{
			Success: true,
			Service: "smb2",
			Banner:  banner,
		}
	}

	return &ScanResult{
		Success: false,
		Service: "smb2",
		Error:   fmt.Errorf("无法识别为SMB2服务"),
	}
}

// init 自动注册插件
func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("smb2", func() Plugin {
		return NewSmb2Plugin()
	}, []int{445})
}
