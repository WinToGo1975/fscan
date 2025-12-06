//go:build plugin_smtp || !plugin_selective

package services

import (
	"context"
	"fmt"
	"net/smtp"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// SMTPErrorType SMTP错误分类
type SMTPErrorType int

const (
	SMTPErrorAuth    SMTPErrorType = iota // 认证错误 - 密码错误，不重试
	SMTPErrorNetwork                      // 网络错误 - 连接问题，可重试
	SMTPErrorUnknown                      // 未知错误
)

// SMTPTestResult SMTP测试结果
type SMTPTestResult struct {
	Success   bool
	ErrorType SMTPErrorType
	Error     error
}

// isSMTPNetworkError 判断是否为SMTP网络错误
func isSMTPNetworkError(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())

	// SMTP网络错误关键词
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
		"smtp: server closed connection",
		"smtp: connection has been closed",
		"read tcp",
		"write tcp",
		"use of closed network connection",
	}

	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}

	return false
}

// isSMTPAuthError 判断是否为SMTP认证错误
func isSMTPAuthError(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())

	// SMTP认证错误关键词
	authErrors := []string{
		"authentication failed",
		"authentication failure",
		"auth failed",
		"login failed",
		"invalid credentials",
		"invalid username or password",
		"username or password incorrect",
		"password incorrect",
		"access denied",
		"permission denied",
		"unauthorized",
		"not authorized",
		"authentication required",
		"535 authentication failed",
		"535 incorrect authentication",
		"535 invalid credentials",
		"535 authentication credentials invalid",
		"534 authentication mechanism is too weak",
		"530 authentication required",
		"530 must authenticate",
		"451 authentication aborted",
		"bad username or password",
		"invalid user",
		"user unknown",
		"mailbox unavailable",
		"relay access denied",
		"relay not permitted",
	}

	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}

	return false
}

// classifySMTPError 分类SMTP错误
func classifySMTPError(err error) SMTPErrorType {
	if err == nil {
		return SMTPErrorUnknown
	}

	if isSMTPAuthError(err) {
		return SMTPErrorAuth
	}

	if isSMTPNetworkError(err) {
		return SMTPErrorNetwork
	}

	return SMTPErrorUnknown
}

type SMTPPlugin struct {
	plugins.BasePlugin
}

func NewSMTPPlugin() *SMTPPlugin {
	return &SMTPPlugin{
		BasePlugin: plugins.NewBasePlugin("smtp"),
	}
}

func (p *SMTPPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("SMTP暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	// 首先检测未授权访问（最重要的安全检查）
	common.LogDebug(fmt.Sprintf("SMTP开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("SMTP %s %s", target, result.Banner))
		return result
	}

	// 生成密码字典并开始暴力破解
	common.LogDebug(fmt.Sprintf("SMTP开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("smtp")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("SMTP没有可用的测试凭据: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "smtp",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("SMTP开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *SMTPPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	// 使用ModuleThreadNum控制并发度，SMTP默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20 // SMTP默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("SMTP并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))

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
				common.LogDebug(fmt.Sprintf("SMTP测试凭据: %s %s:%s", target, cred.Username, cred.Password))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("SMTP上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "smtp",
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
						// SMTP认证成功
						common.LogDebug(fmt.Sprintf("SMTP认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("SMTP %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "smtp",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}

					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == SMTPErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("SMTP认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == SMTPErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("SMTP网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))

								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("SMTP上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "smtp",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("SMTP网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("SMTP未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("SMTP worker完成: %s", target))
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
				Service: "smtp",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("SMTP暴力破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "smtp",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testUnauthorizedAccess 测试SMTP未授权访问和安全问题
func (p *SMTPPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP开始未授权访问检测: %s", target))

	// WrapperTcpWithTimeout内部已包含发包限制检查
	// 测试1: 匿名访问（无认证发送邮件）
	common.LogDebug(fmt.Sprintf("SMTP测试匿名邮件发送: %s", target))
	if result := p.testAnonymousAccess(ctx, info); result != nil {
		return result
	}

	// 测试2: 开放中继检测
	common.LogDebug(fmt.Sprintf("SMTP测试开放中继: %s", target))
	if result := p.testOpenRelay(ctx, info); result != nil {
		return result
	}

	// 测试3: VRFY命令枚举用户
	common.LogDebug(fmt.Sprintf("SMTP测试VRFY命令: %s", target))
	if result := p.testVRFYCommand(ctx, info); result != nil {
		return result
	}

	// 测试4: EXPN命令枚举邮件列表
	common.LogDebug(fmt.Sprintf("SMTP测试EXPN命令: %s", target))
	if result := p.testEXPNCommand(ctx, info); result != nil {
		return result
	}

	common.LogDebug(fmt.Sprintf("SMTP未检测到未授权访问: %s", target))
	return nil
}

// testAnonymousAccess 测试匿名邮件发送
func (p *SMTPPlugin) testAnonymousAccess(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP建立连接测试匿名访问: %s", target))

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan *plugins.Result, 1)

	go func() {
		// 使用统一TCP包装器，支持代理和限流
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err == nil {
			common.LogDebug(fmt.Sprintf("SMTP匿名访问连接成功: %s", target))
		} else {
			common.LogDebug(fmt.Sprintf("SMTP匿名访问连接失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		defer func() { _ = conn.Close() }()

		client, err := smtp.NewClient(conn, info.Host)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP匿名访问客户端创建失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		defer func() { _ = client.Quit() }()

		common.LogDebug(fmt.Sprintf("SMTP匿名访问发送HELLO: %s", target))
		if err := client.Hello("fscan.test"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP匿名访问HELLO失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		// 尝试不认证直接发送邮件
		common.LogDebug(fmt.Sprintf("SMTP匿名访问测试MAIL命令: %s", target))
		if err := client.Mail("anonymous@test.com"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP匿名MAIL命令失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		common.LogDebug(fmt.Sprintf("SMTP匿名访问测试RCPT命令: %s", target))
		if err := client.Rcpt("test@local.domain"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP匿名RCPT命令失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		common.LogDebug(fmt.Sprintf("SMTP检测到匿名邮件发送: %s", target))
		resultChan <- &plugins.Result{
			Success: true,
			Service: "smtp",
			Banner:  "未授权访问 - 允许匿名邮件发送",
		}
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return nil
	}
}

func (p *SMTPPlugin) testOpenRelay(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP开放中继检测建立连接: %s", target))

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan *plugins.Result, 1)

	go func() {
		// 使用统一TCP包装器，支持代理和限流
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err == nil {
			common.LogDebug(fmt.Sprintf("SMTP开放中继连接成功: %s", target))
		} else {
			common.LogDebug(fmt.Sprintf("SMTP开放中继连接失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		defer func() { _ = conn.Close() }()

		client, err := smtp.NewClient(conn, info.Host)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP开放中继客户端创建失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		defer func() { _ = client.Quit() }()

		common.LogDebug(fmt.Sprintf("SMTP开放中继发送HELLO: %s", target))
		if err := client.Hello("fscan.test"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP开放中继HELLO失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		common.LogDebug(fmt.Sprintf("SMTP开放中继测试外部发送者: %s", target))
		if err := client.Mail("test@fscan.test"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP开放中继MAIL失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		// 关键：尝试向外部域发送邮件（开放中继的标志）
		common.LogDebug(fmt.Sprintf("SMTP开放中继测试外部收件人: %s", target))
		if err := client.Rcpt("external@example.com"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP开放中继RCPT失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		common.LogDebug(fmt.Sprintf("SMTP检测到开放中继: %s", target))
		resultChan <- &plugins.Result{
			Success: true,
			Service: "smtp",
			Banner:  "未授权访问 - 开放中继",
		}
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return nil
	}
}

// testVRFYCommand 测试VRFY命令用户枚举
func (p *SMTPPlugin) testVRFYCommand(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP VRFY命令检测建立连接: %s", target))

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan *plugins.Result, 1)

	go func() {
		// 使用统一TCP包装器，支持代理和限流
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err == nil {
			common.LogDebug(fmt.Sprintf("SMTP VRFY检测连接成功: %s", target))
		} else {
			common.LogDebug(fmt.Sprintf("SMTP VRFY检测连接失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

		// 发送基本SMTP握手
		common.LogDebug(fmt.Sprintf("SMTP VRFY检测发送握手: %s", target))
		if _, heloWriteErr := fmt.Fprintf(conn, "HELO fscan.test\r\n"); heloWriteErr != nil {
			common.LogDebug(fmt.Sprintf("SMTP VRFY HELO发送失败: %s, 错误: %v", target, heloWriteErr))
			resultChan <- nil
			return
		}

		// 读取响应
		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP VRFY HELO响应读取失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		response := string(buffer[:n])

		if !strings.HasPrefix(response, "250") {
			common.LogDebug(fmt.Sprintf("SMTP VRFY HELO响应错误: %s, 响应: %s", target, strings.TrimSpace(response)))
			resultChan <- nil
			return
		}

		// 测试VRFY命令枚举常见用户
		testUsers := []string{"admin", "root", "test", "user", "postmaster", "administrator"}

		for _, user := range testUsers {
			common.LogDebug(fmt.Sprintf("SMTP VRFY测试用户: %s %s", target, user))

			if _, err := fmt.Fprintf(conn, "VRFY %s\r\n", user); err != nil {
				common.LogDebug(fmt.Sprintf("SMTP VRFY命令发送失败: %s %s, 错误: %v", target, user, err))
				continue
			}

			n, err := conn.Read(buffer)
			if err != nil {
				common.LogDebug(fmt.Sprintf("SMTP VRFY响应读取失败: %s %s, 错误: %v", target, user, err))
				continue
			}

			vrfyResponse := strings.TrimSpace(string(buffer[:n]))
			common.LogDebug(fmt.Sprintf("SMTP VRFY响应: %s %s, 响应: %s", target, user, vrfyResponse))

			if strings.HasPrefix(vrfyResponse, "250") {
				common.LogDebug(fmt.Sprintf("SMTP检测到VRFY用户枚举: %s, 用户: %s", target, user))
				resultChan <- &plugins.Result{
					Success: true,
					Service: "smtp",
					Banner:  fmt.Sprintf("未授权访问 - VRFY命令枚举用户(%s)", user),
				}
				return
			}
		}

		common.LogDebug(fmt.Sprintf("SMTP未检测到VRFY用户枚举: %s", target))
		resultChan <- nil
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return nil
	}
}

// testEXPNCommand 测试EXPN命令邮件列表枚举
func (p *SMTPPlugin) testEXPNCommand(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP EXPN命令检测建立连接: %s", target))

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan *plugins.Result, 1)

	go func() {
		// 使用统一TCP包装器，支持代理和限流
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err == nil {
			common.LogDebug(fmt.Sprintf("SMTP EXPN检测连接成功: %s", target))
		} else {
			common.LogDebug(fmt.Sprintf("SMTP EXPN检测连接失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}
		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

		// 发送基本SMTP握手
		common.LogDebug(fmt.Sprintf("SMTP EXPN检测发送握手: %s", target))
		if _, heloWriteErr := fmt.Fprintf(conn, "HELO fscan.test\r\n"); heloWriteErr != nil {
			common.LogDebug(fmt.Sprintf("SMTP EXPN HELO发送失败: %s, 错误: %v", target, heloWriteErr))
			resultChan <- nil
			return
		}

		// 读取响应
		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP EXPN HELO响应读取失败: %s, 错误: %v", target, err))
			resultChan <- nil
			return
		}

		response := string(buffer[:n])
		if !strings.HasPrefix(response, "250") {
			common.LogDebug(fmt.Sprintf("SMTP EXPN HELO响应错误: %s, 响应: %s", target, strings.TrimSpace(response)))
			resultChan <- nil
			return
		}

		// 测试EXPN命令枚举常见邮件列表
		testLists := []string{"all", "staff", "users", "admin", "everyone", "postmaster"}

		for _, list := range testLists {
			common.LogDebug(fmt.Sprintf("SMTP EXPN测试邮件列表: %s %s", target, list))

			if _, err := fmt.Fprintf(conn, "EXPN %s\r\n", list); err != nil {
				common.LogDebug(fmt.Sprintf("SMTP EXPN命令发送失败: %s %s, 错误: %v", target, list, err))
				continue
			}

			n, err := conn.Read(buffer)
			if err != nil {
				common.LogDebug(fmt.Sprintf("SMTP EXPN响应读取失败: %s %s, 错误: %v", target, list, err))
				continue
			}

			expnResponse := strings.TrimSpace(string(buffer[:n]))
			common.LogDebug(fmt.Sprintf("SMTP EXPN响应: %s %s, 响应: %s", target, list, expnResponse))

			if strings.HasPrefix(expnResponse, "250") {
				common.LogDebug(fmt.Sprintf("SMTP检测到EXPN邮件列表枚举: %s, 列表: %s", target, list))
				resultChan <- &plugins.Result{
					Success: true,
					Service: "smtp",
					Banner:  fmt.Sprintf("未授权访问 - EXPN命令枚举邮件列表(%s)", list),
				}
				return
			}
		}

		common.LogDebug(fmt.Sprintf("SMTP未检测到EXPN列表枚举: %s", target))
		resultChan <- nil
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return nil
	}
}

// testCredentialWithResult 测试SMTP凭据，返回详细结果用于并发处理
func (p *SMTPPlugin) testCredentialWithResult(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *SMTPTestResult {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	timeout := time.Duration(common.Timeout) * time.Second

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan *SMTPTestResult, 1)

	go func() {
		common.LogDebug(fmt.Sprintf("SMTP测试凭据: %s %s:%s", target, cred.Username, cred.Password))
		common.LogDebug(fmt.Sprintf("SMTP建立TCP连接: %s %s:%s", target, cred.Username, cred.Password))

		conn, err := common.WrapperTcpWithTimeout("tcp", target, timeout)
		if err == nil {
			common.LogDebug(fmt.Sprintf("SMTP TCP连接成功: %s %s:%s", target, cred.Username, cred.Password))
		} else {
			common.LogDebug(fmt.Sprintf("SMTP TCP连接失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
			errorType := classifySMTPError(err)
			resultChan <- &SMTPTestResult{
				Success:   false,
				ErrorType: errorType,
				Error:     err,
			}
			return
		}
		defer func() { _ = conn.Close() }()

		// 设置读写超时
		common.LogDebug(fmt.Sprintf("SMTP设置连接超时: %s %s:%s", target, cred.Username, cred.Password))
		_ = conn.SetDeadline(time.Now().Add(timeout))

		common.LogDebug(fmt.Sprintf("SMTP创建客户端: %s %s:%s", target, cred.Username, cred.Password))
		client, err := smtp.NewClient(conn, info.Host)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP客户端创建失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
			errorType := classifySMTPError(err)
			resultChan <- &SMTPTestResult{
				Success:   false,
				ErrorType: errorType,
				Error:     err,
			}
			return
		}
		defer func() { _ = client.Close() }()

		// 如果有用户名密码，则尝试认证
		if cred.Username != "" {
			common.LogDebug(fmt.Sprintf("SMTP开始认证: %s %s:%s", target, cred.Username, cred.Password))
			auth := smtp.PlainAuth("", cred.Username, cred.Password, info.Host)
			if err := client.Auth(auth); err != nil {
				common.LogDebug(fmt.Sprintf("SMTP认证失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
				errorType := classifySMTPError(err)
				resultChan <- &SMTPTestResult{
					Success:   false,
					ErrorType: errorType,
					Error:     err,
				}
				return
			}
			common.LogDebug(fmt.Sprintf("SMTP认证成功: %s %s:%s", target, cred.Username, cred.Password))
		} else {
			common.LogDebug(fmt.Sprintf("SMTP测试匿名访问: %s", target))
		}

		// 尝试发送邮件测试权限
		common.LogDebug(fmt.Sprintf("SMTP测试MAIL命令权限: %s %s:%s", target, cred.Username, cred.Password))
		if err := client.Mail("test@test.com"); err != nil {
			common.LogDebug(fmt.Sprintf("SMTP MAIL命令失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
			errorType := classifySMTPError(err)
			resultChan <- &SMTPTestResult{
				Success:   false,
				ErrorType: errorType,
				Error:     err,
			}
			return
		}

		common.LogDebug(fmt.Sprintf("SMTP凭据测试成功: %s %s:%s", target, cred.Username, cred.Password))
		resultChan <- &SMTPTestResult{
			Success:   true,
			ErrorType: SMTPErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		common.LogDebug(fmt.Sprintf("SMTP连接被ctx取消: %s", target))
		return &SMTPTestResult{
			Success:   false,
			ErrorType: SMTPErrorNetwork,
			Error:     ctx.Err(),
		}
	}
}

func (p *SMTPPlugin) getServerInfo(ctx context.Context, info *common.HostInfo) string {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP开始获取服务器信息: %s", target))

	// 在 goroutine 中执行阻塞操作，以支持 ctx 取消
	resultChan := make(chan string, 1)

	go func() {
		// 使用统一TCP包装器
		conn, err := common.SafeTCPDial(target, time.Duration(common.Timeout)*time.Second)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP服务器信息连接失败: %s, 错误: %v", target, err))
			resultChan <- ""
			return
		}
		defer func() { _ = conn.Close() }()

		common.LogDebug(fmt.Sprintf("SMTP服务器信息连接成功，读取响应: %s", target))
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))
		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP服务器信息读取失败: %s, 错误: %v", target, err))
			resultChan <- ""
			return
		}

		welcome := strings.TrimSpace(string(buffer[:n]))
		common.LogDebug(fmt.Sprintf("SMTP服务器响应: %s, 内容: %s", target, welcome))

		if strings.HasPrefix(welcome, "220") {
			serverInfo := strings.TrimPrefix(welcome, "220 ")
			common.LogDebug(fmt.Sprintf("SMTP服务器信息解析成功: %s, 信息: %s", target, serverInfo))
			resultChan <- serverInfo
			return
		}

		common.LogDebug(fmt.Sprintf("SMTP服务器信息格式异常: %s, 响应: %s", target, welcome))
		resultChan <- welcome
	}()

	// 等待结果或 ctx 取消
	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		return ""
	}
}

func (p *SMTPPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%d", info.Host, info.Port)

	common.LogDebug(fmt.Sprintf("SMTP开始服务识别: %s", target))

	serverInfo := p.getServerInfo(ctx, info)
	var banner string

	if serverInfo != "" {
		banner = fmt.Sprintf("SMTP邮件服务 (%s)", serverInfo)
		common.LogDebug(fmt.Sprintf("SMTP服务识别成功(含服务器信息): %s, banner: %s", target, banner))
	} else {
		common.LogDebug(fmt.Sprintf("SMTP服务器信息获取失败，尝试简单连接测试: %s", target))
		// 使用统一TCP包装器进行简单连接测试
		conn, err := common.SafeTCPDial(target, time.Duration(common.Timeout)*time.Second)
		if err != nil {
			common.LogDebug(fmt.Sprintf("SMTP简单连接测试失败: %s, 错误: %v", target, err))
			return &plugins.Result{
				Success: false,
				Service: "smtp",
				Error:   err,
			}
		}
		defer func() { _ = conn.Close() }()
		banner = "SMTP邮件服务"
		common.LogDebug(fmt.Sprintf("SMTP服务识别成功(简单连接): %s, banner: %s", target, banner))
	}

	common.LogSuccess(fmt.Sprintf("SMTP %s %s", target, banner))

	return &plugins.Result{
		Success: true,
		Service: "smtp",
		Banner:  banner,
	}
}

func init() {
	plugins.RegisterWithPorts("smtp", func() plugins.Plugin {
		return NewSMTPPlugin()
	}, []int{25, 465, 587, 2525})
}
