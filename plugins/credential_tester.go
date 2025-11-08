package plugins

import (
	"context"
	"fmt"
	"time"

	"github.com/shadow1ng/fscan/common"
)

// CredentialTester 定义凭据测试接口
// 每个服务插件只需实现这个接口，即可使用通用的并发测试逻辑
type CredentialTester interface {
	// TestCredential 测试单个凭据
	TestCredential(ctx context.Context, info *common.HostInfo, cred Credential) *Result

	// GetServiceName 返回服务名称（用于日志）
	GetServiceName() string

	// GetDefaultConcurrency 返回默认并发度
	GetDefaultConcurrency() int
}

// ConcurrentTestConfig 并发测试配置
type ConcurrentTestConfig struct {
	MaxRetries  int           // 最大重试次数，默认3
	RetryDelay  time.Duration // 重试延迟，默认1秒
	Concurrency int           // 并发度，0表示使用默认值
	EnableRetry bool          // 是否启用重试，默认true
}

// DefaultConcurrentTestConfig 返回默认配置
func DefaultConcurrentTestConfig() *ConcurrentTestConfig {
	return &ConcurrentTestConfig{
		MaxRetries:  3,
		RetryDelay:  1 * time.Second,
		Concurrency: 0,
		EnableRetry: true,
	}
}

// TestCredentialsConcurrently 通用并发凭据测试函数
//
// 这个函数实现了所有服务插件通用的并发凭据测试逻辑：
//  1. 创建工作协程池
//  2. 并发测试凭据
//  3. 支持Context取消
//  4. 支持重试机制
//  5. 找到第一个成功凭据后立即返回
//
// 使用示例：
//
//	func (p *MySQLPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *Result {
//	    return TestCredentialsConcurrently(ctx, info, credentials, p, nil)
//	}
func TestCredentialsConcurrently(
	ctx context.Context,
	info *common.HostInfo,
	credentials []Credential,
	tester CredentialTester,
	config *ConcurrentTestConfig,
) *Result {
	// 使用默认配置
	if config == nil {
		config = DefaultConcurrentTestConfig()
	}

	target := fmt.Sprintf("%s:%d", info.Host, info.Port)
	serviceName := tester.GetServiceName()

	// 空凭据列表直接返回失败（避免死锁：concurrency=0 导致无worker启动但主循环永远等待）
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("%s没有可用凭据: %s", serviceName, target))
		return &Result{
			Success: false,
			Service: serviceName,
		}
	}

	// 确定并发度
	concurrency := config.Concurrency
	if concurrency <= 0 {
		concurrency = common.ModuleThreadNum
		if concurrency <= 0 {
			concurrency = tester.GetDefaultConcurrency()
		}
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf(
		"%s并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d",
		serviceName, target, len(credentials), concurrency,
	))

	// 创建工作协程池
	credChan := make(chan Credential, len(credentials))
	resultChan := make(chan *Result, concurrency)
	doneChan := make(chan struct{})

	// 发送所有凭据到通道
	for _, cred := range credentials {
		credChan <- cred
	}
	close(credChan)

	// 启动worker协程
	for i := 0; i < concurrency; i++ {
		go func() {
			for cred := range credChan {
				// 检查是否已找到成功凭据（第一次检查）
				select {
				case <-doneChan:
					return
				default:
				}

				common.LogDebug(fmt.Sprintf(
					"%s测试凭据: %s %s:%s",
					serviceName, target, cred.Username, cred.Password,
				))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("%s上下文取消: %s", serviceName, target))
					resultChan <- &Result{
						Success: false,
						Service: serviceName,
						Error:   ctx.Err(),
					}
					return
				default:
				}

				// 在测试前再次检查doneChan（防止竞态条件）
				select {
				case <-doneChan:
					return
				default:
				}

				// 测试凭据（带重试机制）
				var result *Result
				if config.EnableRetry {
					result = testWithRetry(ctx, info, cred, tester, config.MaxRetries, config.RetryDelay)
				} else {
					result = tester.TestCredential(ctx, info, cred)
				}

				if result.Success {
					common.LogDebug(fmt.Sprintf(
						"%s认证成功: %s %s:%s",
						serviceName, target, cred.Username, cred.Password,
					))
					common.LogSuccess(fmt.Sprintf(
						"%s %s %s:%s",
						serviceName, target, cred.Username, cred.Password,
					))

					result.Service = serviceName
					result.Username = cred.Username
					result.Password = cred.Password

					// 找到成功凭据，通知所有worker停止
					close(doneChan)
					resultChan <- result
					return
				}

				// 处理错误（非连接拒绝的错误才记录）
				if result.Error != nil && !isConnectionRefused(result.Error) {
					common.LogDebug(fmt.Sprintf(
						"%s凭据测试失败: %s %s:%s, 错误: %v",
						serviceName, target, cred.Username, cred.Password, result.Error,
					))
				}
			}
			// worker完成所有凭据测试
			resultChan <- &Result{Success: false, Service: serviceName}
		}()
	}

	// 收集结果
	successCount := 0
	workersCompleted := 0

	for {
		select {
		case result := <-resultChan:
			if result.Success {
				common.LogDebug(fmt.Sprintf("%s暴力破解成功: %s", serviceName, target))
				return result
			}
			workersCompleted++
			if workersCompleted >= concurrency {
				common.LogDebug(fmt.Sprintf(
					"%s暴力破解完成: %s, 成功: %d/%d",
					serviceName, target, successCount, len(credentials),
				))
				return &Result{
					Success: false,
					Service: serviceName,
				}
			}

		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("%s暴力破解被取消: %s", serviceName, target))
			return &Result{
				Success: false,
				Service: serviceName,
				Error:   ctx.Err(),
			}
		}
	}
}

// testWithRetry 带重试机制的凭据测试
func testWithRetry(
	ctx context.Context,
	info *common.HostInfo,
	cred Credential,
	tester CredentialTester,
	maxRetries int,
	retryDelay time.Duration,
) *Result {
	var result *Result

	for attempt := 0; attempt < maxRetries; attempt++ {
		// 检查Context
		select {
		case <-ctx.Done():
			return &Result{
				Success: false,
				Service: tester.GetServiceName(),
				Error:   ctx.Err(),
			}
		default:
		}

		result = tester.TestCredential(ctx, info, cred)

		// 成功或非临时错误，立即返回
		if result.Success || !isRetryableError(result.Error) {
			return result
		}

		// 最后一次尝试失败，不再重试
		if attempt == maxRetries-1 {
			break
		}

		// 等待后重试
		common.LogDebug(fmt.Sprintf(
			"%s凭据测试失败，%v后重试 (尝试 %d/%d): %s:%s",
			tester.GetServiceName(), retryDelay, attempt+1, maxRetries,
			cred.Username, cred.Password,
		))

		select {
		case <-time.After(retryDelay):
		case <-ctx.Done():
			return &Result{
				Success: false,
				Service: tester.GetServiceName(),
				Error:   ctx.Err(),
			}
		}
	}

	return result
}

// isRetryableError 判断错误是否可重试
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	errStr := err.Error()

	// 认证错误，不应重试（避免账号锁定）
	authErrors := []string{
		"access denied",
		"authentication failed",
		"invalid credentials",
		"invalid password",
		"invalid username",
		"login failed",
		"unauthorized",
		"permission denied",
		"auth fail",
	}

	for _, authErr := range authErrors {
		if contains(errStr, authErr) {
			return false
		}
	}

	// 临时网络错误，可以重试
	retryableErrors := []string{
		"timeout",
		"connection reset",
		"broken pipe",
		"temporary failure",
		"too many open files",
	}

	for _, retryable := range retryableErrors {
		if contains(errStr, retryable) {
			return true
		}
	}

	// 默认：未知错误不重试（安全策略）
	return false
}

// isConnectionRefused 判断是否为连接拒绝错误
func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	return contains(err.Error(), "connection refused")
}

// contains 字符串包含检查（不区分大小写）
func contains(s, substr string) bool {
	if len(s) == 0 || len(substr) == 0 {
		return false
	}
	// 转小写后检查包含关系
	sLower := ""
	substrLower := ""
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			sLower += string(c + 32)
		} else {
			sLower += string(c)
		}
	}
	for _, c := range substr {
		if c >= 'A' && c <= 'Z' {
			substrLower += string(c + 32)
		} else {
			substrLower += string(c)
		}
	}
	// 检查子字符串包含
	for i := 0; i <= len(sLower)-len(substrLower); i++ {
		if sLower[i:i+len(substrLower)] == substrLower {
			return true
		}
	}
	return false
}
