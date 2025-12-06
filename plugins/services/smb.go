//go:build plugin_smb || !plugin_selective

package services

import (
	"context"
	"fmt"
	iofs "io/fs"
	"net"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
	"github.com/stacktitan/smb/smb"
)

// SmbPlugin SMB弱密码检测插件
type SmbPlugin struct {
	plugins.BasePlugin
}

// SMBErrorType SMB错误分类
type SMBErrorType int

const (
	SMBErrorAuth    SMBErrorType = iota // 认证错误 - 密码错误，不重试
	SMBErrorNetwork                     // 网络错误 - 连接问题，可重试
	SMBErrorUnknown                     // 未知错误
)

// NewSmbPlugin 创建SMB插件
func NewSmbPlugin() *SmbPlugin {
	return &SmbPlugin{
		BasePlugin: plugins.NewBasePlugin("smb"),
	}
}

// isSMBNetworkError 判断是否为SMB网络错误
func isSMBNetworkError(err error) bool {
	if err == nil {
		common.LogDebug("SMB错误分类: 错误为nil，非网络错误")
		return false
	}

	errStr := strings.ToLower(err.Error())
	common.LogDebug(fmt.Sprintf("SMB网络错误检测: 原始错误='%s'", errStr))

	// SMB网络错误关键词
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
		"socket",
		"network",
		"unreachable",
		"reset",
		// SMB特定网络错误
		"smb: could not connect",
		"smb: connection failed",
		"smb: transport error",
		"smb: protocol error",
		"smb: server unreachable",
		"smb: session closed",
		"smb: connection dropped",
		"smb: network timeout",
	}

	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			common.LogDebug(fmt.Sprintf("SMB网络错误匹配关键词: '%s'", keyword))
			return true
		}
	}

	common.LogDebug("SMB错误分类: 未匹配到网络错误关键词")
	return false
}

// isSMBAuthError 判断是否为SMB认证错误
func isSMBAuthError(err error) bool {
	if err == nil {
		common.LogDebug("SMB错误分类: 错误为nil，非认证错误")
		return false
	}

	errStr := strings.ToLower(err.Error())
	common.LogDebug(fmt.Sprintf("SMB认证错误检测: 原始错误='%s'", errStr))

	// SMB认证错误关键词
	authErrors := []string{
		// 基础认证错误
		"invalid username",
		"invalid password",
		"authentication failed",
		"logon failed",
		"logon failure",
		"access denied",
		"permission denied",
		"unauthorized",
		"login failed",
		"bad username",
		"bad password",
		"wrong password",
		"incorrect password",
		"invalid credentials",
		"bad credentials",
		"authentication error",
		"auth failed",
		"login denied",
		"credential",
		"user not found",
		"invalid account",
		"account locked",
		"account disabled",
		"password expired",
		// SMB特定认证错误
		"smb: authentication failed",
		"smb: invalid user",
		"smb: invalid password",
		"smb: access denied",
		"smb: logon failure",
		"smb: bad password",
		"smb: user unknown",
		"smb: wrong password",
		"smb: login failed",
		"smb: unauthorized",
		// NT状态码
		"nt_status_logon_failure",
		"nt_status_wrong_password",
		"nt_status_no_such_user",
		"nt_status_access_denied",
		"nt_status_account_disabled",
		"nt_status_account_locked_out",
		"nt_status_password_expired",
		"nt_status_invalid_logon_hours",
		"nt_status_invalid_workstation",
		"nt_status_password_must_change",
		"nt_status_account_restriction",
		"nt_status_bad_network_name",
		"nt_status_bad_device_type",
		"status_logon_failure",
		"status_wrong_password",
		"status_access_denied",
	}

	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			common.LogDebug(fmt.Sprintf("SMB认证错误匹配关键词: '%s'", keyword))
			return true
		}
	}

	common.LogDebug("SMB错误分类: 未匹配到认证错误关键词")
	return false
}

// classifySMBError 分类SMB错误 - 整合错误分析逻辑
func (p *SmbPlugin) classifySMBError(err error) SMBErrorType {
	if err == nil {
		common.LogDebug("SMB错误分类: 错误为nil，返回SMBErrorUnknown")
		return SMBErrorUnknown
	}

	common.LogDebug(fmt.Sprintf("SMB开始错误分类: %v", err))

	if isSMBNetworkError(err) {
		common.LogDebug("SMB错误分类结果: 网络错误 (SMBErrorNetwork)")
		return SMBErrorNetwork
	}

	if isSMBAuthError(err) {
		common.LogDebug("SMB错误分类结果: 认证错误 (SMBErrorAuth)")
		return SMBErrorAuth
	}

	common.LogDebug("SMB错误分类结果: 未知错误 (SMBErrorUnknown)")
	return SMBErrorUnknown
}

// GetName 实现Plugin接口

// GetPorts 实现Plugin接口

// testCredentialsConcurrently 并发测试多个凭据
func (p *SmbPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	common.LogDebug(fmt.Sprintf("SMB进入并发测试函数: %s", target))

	// 使用ModuleThreadNum控制并发度，SMB默认20并发
	concurrency := common.ModuleThreadNum
	common.LogDebug(fmt.Sprintf("SMB并发度配置: ModuleThreadNum=%d", concurrency))

	if concurrency <= 0 {
		concurrency = 20 // SMB默认并发度
		common.LogDebug(fmt.Sprintf("SMB使用默认并发度: %d", concurrency))
	}
	if concurrency > len(credentials) {
		originalConcurrency := concurrency
		concurrency = len(credentials)
		common.LogDebug(fmt.Sprintf("SMB调整并发度(凭据数量限制): %d -> %d", originalConcurrency, concurrency))
	}

	common.LogDebug(fmt.Sprintf("SMB并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))

	// 创建工作协程池
	common.LogDebug(fmt.Sprintf("SMB创建通道: 凭据通道容量=%d, 结果通道容量=%d", len(credentials), concurrency))
	credChan := make(chan plugins.Credential, len(credentials))
	resultChan := make(chan *ScanResult, concurrency)

	// 发送所有凭据到通道
	common.LogDebug(fmt.Sprintf("SMB开始向通道发送凭据: %d个", len(credentials)))
	for i, cred := range credentials {
		common.LogDebug(fmt.Sprintf("SMB发送凭据[%d]: %s:%s", i+1, cred.Username, cred.Password))
		credChan <- cred
	}
	close(credChan)
	common.LogDebug("SMB凭据通道关闭完成")

	// 启动worker协程
	common.LogDebug(fmt.Sprintf("SMB开始启动%d个worker协程", concurrency))
	for i := 0; i < concurrency; i++ {
		workerID := i + 1
		go func(id int) {
			common.LogDebug(fmt.Sprintf("SMB Worker[%d] 启动: %s", id, target))
			processedCount := 0
			for cred := range credChan {
				processedCount++
				common.LogDebug(fmt.Sprintf("SMB Worker[%d] 测试凭据[%d]: %s %s:%s", id, processedCount, target, cred.Username, cred.Password))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("SMB Worker[%d] 上下文取消: %s", id, target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "smb",
						Error:   ctx.Err(),
					}
					return
				default:
					common.LogDebug(fmt.Sprintf("SMB Worker[%d] 上下文正常，继续测试: %s", id, target))
				}

				// 带重试机制的凭据测试
				maxRetries := 3
				retryDelay := 1 * time.Second
				common.LogDebug(fmt.Sprintf("SMB Worker[%d] 开始测试凭据: maxRetries=%d, retryDelay=%s", id, maxRetries, retryDelay))

				for attempt := 0; attempt < maxRetries; attempt++ {
					common.LogDebug(fmt.Sprintf("SMB Worker[%d] 尝试次数[%d/%d]: %s %s:%s", id, attempt+1, maxRetries, target, cred.Username, cred.Password))
					// 测试凭据
					testResult := p.testCredential(ctx, info, cred)

					if testResult != nil && testResult.Success {
						// SMB认证成功
						common.LogDebug(fmt.Sprintf("SMB Worker[%d] 认证成功: %s %s:%s", id, target, cred.Username, cred.Password))
						var successMsg string
						if common.Domain != "" {
							successMsg = fmt.Sprintf("SMB %s %s\\%s:%s", target, common.Domain, cred.Username, cred.Password)
						} else {
							successMsg = fmt.Sprintf("SMB %s %s:%s", target, cred.Username, cred.Password)
						}
						common.LogSuccess(successMsg)

						successResult := &ScanResult{
							Success:  true,
							Service:  "smb",
							Username: cred.Username,
							Password: cred.Password,
							Banner:   testResult.Banner,
						}
						common.LogDebug(fmt.Sprintf("SMB Worker[%d] 返回成功结果: %s", id, target))
						resultChan <- successResult
						return
					}

					// 失败了，判断错误类型
					if testResult != nil && testResult.Error != nil {
						errorType := p.classifySMBError(testResult.Error)
						common.LogDebug(fmt.Sprintf("SMB Worker[%d] 测试失败，分析错误类型: %v", id, errorType))
						if errorType == SMBErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("SMB Worker[%d] 认证失败(密码错误)，不重试: %s %s:%s", id, target, cred.Username, cred.Password))
							break
						} else if errorType == SMBErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("SMB Worker[%d] 网络错误(重试 %d/%d): %s %s:%s, 错误: %v", id, attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))

								// 检查Context是否被取消
								common.LogDebug(fmt.Sprintf("SMB Worker[%d] 开始重试等待: %s", id, retryDelay))
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("SMB Worker[%d] 上下文取消，停止重试: %s", id, target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "smb",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									common.LogDebug(fmt.Sprintf("SMB Worker[%d] 重试等待完成，继续下次尝试: %s", id, target))
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("SMB Worker[%d] 网络错误(重试失败): %s %s:%s, 错误: %v", id, target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("SMB Worker[%d] 未知错误，不重试: %s %s:%s, 错误: %v", id, target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("SMB Worker[%d] 完成，已处理%d个凭据: %s", id, processedCount, target))
			resultChan <- nil
		}(workerID)
	}

	// 收集结果
	common.LogDebug(fmt.Sprintf("SMB开始收集%d个worker结果: %s", concurrency, target))
	completedWorkers := 0
	for i := 0; i < concurrency; i++ {
		common.LogDebug(fmt.Sprintf("SMB等待Worker结果[%d/%d]: %s", i+1, concurrency, target))
		select {
		case result := <-resultChan:
			completedWorkers++
			common.LogDebug(fmt.Sprintf("SMB收到Worker结果[%d/%d]: success=%v", completedWorkers, concurrency, result != nil && result.Success))
			if result != nil {
				if result.Success {
					// 找到有效凭据，立即返回
					common.LogDebug(fmt.Sprintf("SMB找到有效凭据，立即返回: %s %s:%s", target, result.Username, result.Password))
					return result
				}
				// 错误结果，继续等待其他结果
				common.LogDebug(fmt.Sprintf("SMB收到错误结果，继续等待: %v", result.Error))
			} else {
				common.LogDebug("SMB收到空结果（Worker未找到有效凭据）")
			}
		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("SMB结果收集过程中上下文取消: %s", target))
			return &ScanResult{
				Success: false,
				Service: "smb",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("SMB暴力破觢完成，所有%d个worker完成，未发现弱密码: %s", completedWorkers, target))
	return &ScanResult{
		Success: false,
		Service: "smb",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// Scan 执行SMB扫描 - 实现plugins.Plugin接口
func (p *SmbPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	common.LogDebug(fmt.Sprintf("SMB扫描开始: %s", target))

	// 检查端口
	if info.Port != 445 {
		common.LogDebug(fmt.Sprintf("SMB插件仅支持445端口，当前端口: %d", info.Port))
		return &ScanResult{
			Success: false,
			Service: "smb",
			Error:   fmt.Errorf("SMB插件仅支持445端口"),
		}
	}

	// 如果禁用暴力破解，只做服务识别
	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("SMB暴力破解已禁用，仅进行服务识别: %s", target))
		result := p.identifyService(ctx, info)
		common.LogDebug(fmt.Sprintf("SMB服务识别结果: success=%v", result != nil && result.Success))
		return result
	}

	common.LogDebug(fmt.Sprintf("SMB开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogDebug(fmt.Sprintf("SMB检测到未授权访问: %s", target))
		var successMsg string
		if common.Domain != "" {
			successMsg = fmt.Sprintf("SMB %s 未授权访问 - %s\\%s:%s", target, common.Domain, result.Username, result.Password)
		} else {
			successMsg = fmt.Sprintf("SMB %s 未授权访问 - %s:%s", target, result.Username, result.Password)
		}
		common.LogSuccess(successMsg)
		return result
	}
	common.LogDebug(fmt.Sprintf("SMB未检测到未授权访问，继续暴力破觢: %s", target))

	common.LogDebug(fmt.Sprintf("SMB开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("smb")
	common.LogDebug(fmt.Sprintf("SMB生成凭据完成: %d个", len(credentials)))
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("SMB没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "smb",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("SMB开始并发暴力破觢: %s, 凭据数量: %d", target, len(credentials)))

	// 使用多线程并发测试凭据
	result := p.testCredentialsConcurrently(ctx, info, credentials)
	common.LogDebug(fmt.Sprintf("SMB扫描完成: %s, success=%v", target, result != nil && result.Success))
	return result
}

// testCredential 测试单个凭据 - 返回详细测试结果
func (p *SmbPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	common.LogDebug(fmt.Sprintf("SMB开始测试凭据: %s %s:%s", target, cred.Username, cred.Password))

	// smb.NewSession内部会建立TCP连接，发包限制检查由底层连接处理
	options := smb.Options{
		Host:        info.Host,
		Port:        445,
		User:        cred.Username,
		Password:    cred.Password,
		Domain:      common.Domain,
		Workstation: "",
	}
	common.LogDebug(fmt.Sprintf("SMB设置连接选项: %s, Domain=%s", target, common.Domain))

	// 设置超时
	timeout := time.Duration(common.Timeout) * time.Second
	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	common.LogDebug(fmt.Sprintf("SMB设置超时: %s, timeout=%s", target, timeout))

	// 在协程中执行连接测试
	type testResult struct {
		success bool
		error   error
		banner  string
	}
	resultChan := make(chan *testResult, 1)
	common.LogDebug(fmt.Sprintf("SMB开始连接测试: %s", target))

	go func() {
		common.LogDebug(fmt.Sprintf("SMB测试协程启动: %s %s:%s", target, cred.Username, cred.Password))
		session, err := smb.NewSession(options, false)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMB连接失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
			common.IncrementTCPFailedPacketCount()
			resultChan <- &testResult{
				success: false,
				error:   err,
				banner:  "",
			}
			return
		}
		defer func() { session.Close() }()
		common.LogDebug(fmt.Sprintf("SMB连接成功: %s %s:%s, 认证状态: %v", target, cred.Username, cred.Password, session.IsAuthenticated))

		if session.IsAuthenticated {
			common.LogDebug(fmt.Sprintf("SMB认证成功: %s %s:%s", target, cred.Username, cred.Password))
			common.IncrementTCPSuccessPacketCount()
			banner := "SMB文件共享服务 - 认证成功"
			resultChan <- &testResult{
				success: true,
				error:   nil,
				banner:  banner,
			}
		} else {
			common.LogDebug(fmt.Sprintf("SMB认证失败: %s %s:%s", target, cred.Username, cred.Password))
			common.IncrementTCPFailedPacketCount()
			resultChan <- &testResult{
				success: false,
				error:   fmt.Errorf("认证失败：用户名或密码错误"),
				banner:  "",
			}
		}
	}()

	// 等待结果或超时
	common.LogDebug(fmt.Sprintf("SMB等待测试结果: %s", target))
	select {
	case result := <-resultChan:
		if result.success {
			common.LogDebug(fmt.Sprintf("SMB凭据测试成功: %s %s:%s", target, cred.Username, cred.Password))
			return &ScanResult{
				Success:  true,
				Service:  "smb",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   result.banner,
			}
		} else {
			common.LogDebug(fmt.Sprintf("SMB凭据测试失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.error))
			_ = p.classifySMBError(result.error) // 错误分类仅用于日志记录
			return &ScanResult{
				Success: false,
				Service: "smb",
				Error:   result.error,
			}
		}
	case <-timeoutCtx.Done():
		common.LogDebug(fmt.Sprintf("SMB连接超时: %s %s:%s", target, cred.Username, cred.Password))
		return &ScanResult{
			Success: false,
			Service: "smb",
			Error:   fmt.Errorf("连接超时"),
		}
	case <-ctx.Done():
		common.LogDebug(fmt.Sprintf("SMB上下文取消: %s %s:%s", target, cred.Username, cred.Password))
		return &ScanResult{
			Success: false,
			Service: "smb",
			Error:   ctx.Err(),
		}
	}
}

// testUnauthorizedAccess 测试未授权访问（使用go-smb2库遍历共享文件）
func (p *SmbPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	common.LogDebug(fmt.Sprintf("SMB开始测试未授权访问: %s", target))

	// 测试常见的匿名登录组合
	unauthorizedCreds := []plugins.Credential{
		{Username: "", Password: ""},          // 空用户名密码
		{Username: "guest", Password: ""},     // guest空密码
		{Username: "anonymous", Password: ""}, // anonymous空密码
	}

	for i, cred := range unauthorizedCreds {
		common.LogDebug(fmt.Sprintf("SMB测试未授权访问[%d]: %s %s:%s", i+1, target, cred.Username, cred.Password))

		// 尝试使用go-smb2连接并列出共享
		shareInfo, err := p.listSMBShares(info, cred.Username, cred.Password)
		if err == nil && len(shareInfo) > 0 {
			common.LogDebug(fmt.Sprintf("SMB检测到未授权访问: %s %s:%s, 共享数: %d", target, cred.Username, cred.Password, len(shareInfo)))

			// 构造输出信息
			var output strings.Builder
			displayUser := cred.Username
			if displayUser == "" {
				displayUser = "<empty>"
			}
			output.WriteString(fmt.Sprintf("SMB %s 匿名访问 - %s:%s", target, displayUser, cred.Password))
			for _, info := range shareInfo {
				output.WriteString(fmt.Sprintf("\n%s", info))
			}

			common.LogSuccess(output.String())

			return &ScanResult{
				Success:  true,
				Service:  "smb",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   "SMB匿名访问",
			}
		}
		common.LogDebug(fmt.Sprintf("SMB未授权访问测试失败[%d]: %s %s:%s", i+1, target, cred.Username, cred.Password))
	}

	common.LogDebug(fmt.Sprintf("SMB未检测到未授权访问: %s", target))
	return nil
}

// listSMBShares 列出SMB共享并遍历文件（使用go-smb2）
func (p *SmbPlugin) listSMBShares(info *common.HostInfo, username, password string) ([]string, error) {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	timeout := time.Duration(common.Timeout*2) * time.Second

	// 建立TCP连接
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		common.LogDebug(fmt.Sprintf("SMB TCP连接失败: %s, 错误: %v", target, err))
		return nil, err
	}
	defer conn.Close()

	// 创建SMB2拨号器
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     username,
			Password: password,
			Domain:   common.Domain,
		},
	}

	// SMB2登录认证
	s, err := d.Dial(conn)
	if err != nil {
		common.LogDebug(fmt.Sprintf("SMB2登录失败: %s, 用户: %s, 错误: %v", target, username, err))
		return nil, err
	}
	defer func() { _ = s.Logoff() }() // 忽略清理错误

	common.LogDebug(fmt.Sprintf("SMB2登录成功: %s, 用户: %s", target, username))

	// 列出所有共享目录
	shares, err := s.ListSharenames()
	if err != nil {
		common.LogDebug(fmt.Sprintf("SMB列出共享失败: %s, 错误: %v", target, err))
		return nil, err
	}

	common.LogDebug(fmt.Sprintf("SMB共享列表: %s, 共享数: %d", target, len(shares)))

	var shareInfo []string
	systemShares := map[string]bool{
		"ADMIN$": true,
		"C$":     true,
		"IPC$":   true,
	}

	// 遍历每个共享
	for _, shareName := range shares {
		// 跳过系统共享
		if systemShares[shareName] {
			common.LogDebug(fmt.Sprintf("SMB跳过系统共享: %s", shareName))
			continue
		}

		common.LogDebug(fmt.Sprintf("SMB开始挂载共享: %s", shareName))

		// 挂载共享
		fs, err := s.Mount(shareName)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMB挂载共享失败: %s, 错误: %v", shareName, err))
			continue
		}
		defer func() { _ = fs.Umount() }() // 忽略清理错误

		// 遍历共享文件
		fileCount := 0
		maxFiles := 10 // 每个共享最多显示10个文件
		err = iofs.WalkDir(fs.DirFS("."), ".", func(path string, d iofs.DirEntry, err error) error {
			if err != nil {
				return nil // 忽略错误，继续遍历
			}

			if path != "." && fileCount < maxFiles {
				shareInfo = append(shareInfo, fmt.Sprintf("   [->] [%s] %s", shareName, path))
				fileCount++
			}

			// 达到上限后停止遍历当前共享
			if fileCount >= maxFiles {
				return iofs.SkipDir
			}

			return nil
		})

		if err != nil {
			common.LogDebug(fmt.Sprintf("SMB遍历共享失败: %s, 错误: %v", shareName, err))
		} else {
			common.LogDebug(fmt.Sprintf("SMB成功遍历共享: %s, 文件数: %d", shareName, fileCount))
		}
	}

	return shareInfo, nil
}

// identifyService 服务识别
func (p *SmbPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	common.LogDebug(fmt.Sprintf("SMB开始服务识别: %s", target))

	// testCredential内部会建立TCP连接，发包限制检查由底层连接处理
	result := p.testCredential(ctx, info, plugins.Credential{Username: "", Password: ""})
	if result != nil && result.Success {
		banner := "SMB文件共享服务"
		common.LogDebug(fmt.Sprintf("SMB服务识别成功: %s", target))
		common.LogSuccess(fmt.Sprintf("SMB %s %s", target, banner))

		return &ScanResult{
			Success: true,
			Service: "smb",
			Banner:  banner,
		}
	}

	common.LogDebug(fmt.Sprintf("SMB服务识别失败: %s", target))
	return &ScanResult{
		Success: false,
		Service: "smb",
		Error:   fmt.Errorf("无法识别为SMB服务"),
	}
}

// init 自动注册插件
func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("smb", func() Plugin {
		return NewSmbPlugin()
	}, []int{445})
}
