package services

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "github.com/lib/pq"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// PostgreSQLErrorType PostgreSQL错误分类
type PostgreSQLErrorType int

const (
	PostgreSQLErrorAuth    PostgreSQLErrorType = iota // 认证错误 - 密码错误，不重试
	PostgreSQLErrorNetwork                             // 网络错误 - 连接问题，可重试
	PostgreSQLErrorUnknown                             // 未知错误
)

// PostgreSQLTestResult PostgreSQL测试结果
type PostgreSQLTestResult struct {
	Client    *sql.DB
	ErrorType PostgreSQLErrorType
	Error     error
}

// isPostgreSQLNetworkError 判断是否为PostgreSQL网络错误
func isPostgreSQLNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// PostgreSQL网络错误关键词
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
		"pq: server closed the connection unexpectedly",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isPostgreSQLAuthError 判断是否为PostgreSQL认证错误
func isPostgreSQLAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// PostgreSQL认证错误关键词
	authErrors := []string{
		"authentication failed",
		"password authentication failed",
		"role does not exist",
		"invalid authorization",
		"permission denied",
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
		"auth failed",
		"not authorized",
		"pq: password authentication failed",
		"pq: role",
		"pq: invalid authorization specification",
		"pq: permission denied",
		"pq: authentication failed",
		"pq: FATAL: password authentication failed",
		"pq: FATAL: role",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyPostgreSQLError 分类PostgreSQL错误
func classifyPostgreSQLError(err error) PostgreSQLErrorType {
	if err == nil {
		return PostgreSQLErrorUnknown
	}
	
	if isPostgreSQLAuthError(err) {
		return PostgreSQLErrorAuth
	}
	
	if isPostgreSQLNetworkError(err) {
		return PostgreSQLErrorNetwork
	}
	
	return PostgreSQLErrorUnknown
}

type PostgreSQLPlugin struct {
	plugins.BasePlugin
}

func NewPostgreSQLPlugin() *PostgreSQLPlugin {
	return &PostgreSQLPlugin{
		BasePlugin: plugins.NewBasePlugin("postgresql"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *PostgreSQLPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，PostgreSQL默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // PostgreSQL默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("PostgreSQL测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("PostgreSQL上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "postgresql", 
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
						// PostgreSQL认证成功
						common.LogDebug(fmt.Sprintf("PostgreSQL认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("PostgreSQL %s %s:%s", target, cred.Username, cred.Password))

						testResult.Client.Close() // 关闭连接
						resultChan <- &ScanResult{
							Success:  true,
							Service:  "postgresql",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == PostgreSQLErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("PostgreSQL认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == PostgreSQLErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("PostgreSQL网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("PostgreSQL上下文取消，停止重试: %s", target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "postgresql",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("PostgreSQL网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("PostgreSQL未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("PostgreSQL worker完成: %s", target))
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
				Service: "postgresql",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("PostgreSQL暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "postgresql",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *PostgreSQLPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("PostgreSQL暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("PostgreSQL %s %s", target, result.Banner))
		return result
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL开始生成凭据: %s", target))
	credentials := GenerateCredentials("postgresql")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("PostgreSQL没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "postgresql",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


// testCredential 测试PostgreSQL凭据，返回详细结果用于并发处理
func (p *PostgreSQLPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *PostgreSQLTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("PostgreSQL连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("PostgreSQL发包限制阻止连接: %s", target))
		return &PostgreSQLTestResult{
			Client:    nil,
			ErrorType: PostgreSQLErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL开始连接: %s %s:%s", target, cred.Username, cred.Password))
	
	connStr := fmt.Sprintf("postgres://%s:%s@%s:%s/postgres?sslmode=disable&connect_timeout=%d",
		cred.Username, cred.Password, info.Host, info.Ports, common.Timeout)

	db, err := sql.Open("postgres", connStr)
	if err != nil {
		common.LogDebug(fmt.Sprintf("PostgreSQL打开连接失败: %s, 错误: %v", target, err))
		errorType := classifyPostgreSQLError(err)
		return &PostgreSQLTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	db.SetConnMaxLifetime(time.Duration(common.Timeout) * time.Second)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	common.LogDebug(fmt.Sprintf("PostgreSQL测试连接(ping): %s %s:%s", target, cred.Username, cred.Password))
	err = db.PingContext(pingCtx)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("PostgreSQL ping失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
		db.Close()
		errorType := classifyPostgreSQLError(err)
		return &PostgreSQLTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	
	// 连接成功，计数TCP成功包
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("PostgreSQL连接成功: %s %s:%s", target, cred.Username, cred.Password))

	return &PostgreSQLTestResult{
		Client:    db,
		ErrorType: PostgreSQLErrorUnknown, // 成功时错误类型无意义
		Error:     nil,
	}
}

// testUnauthorizedAccess 测试PostgreSQL未授权访问
func (p *PostgreSQLPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("PostgreSQL未授权检测 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("PostgreSQL未授权检测被发包限制阻止: %s", target))
		return nil
	}
	
	common.LogDebug(fmt.Sprintf("PostgreSQL开始未授权访问检测: %s", target))
	
	// 测试无认证连接 (trust方式)
	connStr := fmt.Sprintf("postgres://postgres@%s:%s/postgres?sslmode=disable&connect_timeout=%d",
		info.Host, info.Ports, common.Timeout)

	common.LogDebug(fmt.Sprintf("PostgreSQL测试trust认证方式: %s", target))
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		common.LogDebug(fmt.Sprintf("PostgreSQL无认证连接失败(打开): %s, 错误: %v", target, err))
		return nil
	}
	defer db.Close()

	db.SetConnMaxLifetime(time.Duration(common.Timeout) * time.Second)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	err = db.PingContext(pingCtx)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("PostgreSQL无认证连接失败(ping): %s, 错误: %v", target, err))
		
		// 检查是否是认证错误，如果不是认证错误，可能是trust方式
		errStr := strings.ToLower(err.Error())
		if !strings.Contains(errStr, "authentication") && 
		   !strings.Contains(errStr, "password") && 
		   !strings.Contains(errStr, "role") {
			// 可能是网络问题或其他错误，但不是认证问题，继续检查
			common.LogDebug(fmt.Sprintf("PostgreSQL非认证错误，可能支持trust方式: %s", target))
		}
		return nil
	}
	
	// 连接成功，表明支持无密码访问
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("PostgreSQL检测到未授权访问(trust认证): %s", target))
	
	// 尝试执行一个简单查询验证权限
	common.LogDebug(fmt.Sprintf("PostgreSQL测试查询权限: %s", target))
	queryCtx, queryCancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer queryCancel()
	
	var version string
	err = db.QueryRowContext(queryCtx, "SELECT version()").Scan(&version)
	if err != nil {
		common.LogDebug(fmt.Sprintf("PostgreSQL查询失败但连接成功: %s, 错误: %v", target, err))
		// 即使查询失败，如果能连接就算未授权访问
		return &ScanResult{
			Success: true,
			Service: "postgresql",
			Banner:  "未授权访问(trust认证)",
		}
	}
	
	common.LogDebug(fmt.Sprintf("PostgreSQL查询成功，版本信息: %s", version))
	banner := fmt.Sprintf("未授权访问(trust认证) - %s", version)
	if len(banner) > 100 {
		banner = banner[:100] + "..."
	}
	
	return &ScanResult{
		Success: true,
		Service: "postgresql",
		Banner:  banner,
	}
}






func (p *PostgreSQLPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("PostgreSQL开始服务识别: %s", target))

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("PostgreSQL识别 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("PostgreSQL服务识别被发包限制阻止: %s", target))
		return &ScanResult{
			Success: false,
			Service: "postgresql",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL使用无效凭据进行服务识别: %s", target))
	connStr := fmt.Sprintf("postgres://invalid:invalid@%s:%s/postgres?sslmode=disable&connect_timeout=%d",
		info.Host, info.Ports, common.Timeout)

	db, err := sql.Open("postgres", connStr)
	if err != nil {
		common.LogDebug(fmt.Sprintf("PostgreSQL服务识别打开连接失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "postgresql",
			Error:   err,
		}
	}
	defer db.Close()

	common.LogDebug(fmt.Sprintf("PostgreSQL服务识别执行ping测试: %s", target))
	pingCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	err = db.PingContext(pingCtx)
	
	// 统计包数量
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("PostgreSQL服务识别ping失败: %s, 错误: %v", target, err))
	} else {
		common.IncrementTCPSuccessPacketCount()
		common.LogDebug(fmt.Sprintf("PostgreSQL服务识别ping成功: %s", target))
	}
	
	// 改进识别逻辑：任何PostgreSQL相关的响应都认为是有效服务
	var banner string
	if err != nil {
		errMsg := strings.ToLower(err.Error())
		common.LogDebug(fmt.Sprintf("PostgreSQL分析错误消息进行服务识别: %s, 错误: %s", target, errMsg))
		
		// PostgreSQL常见错误关键词
		if strings.Contains(errMsg, "postgres") || 
		   strings.Contains(errMsg, "authentication") || 
		   strings.Contains(errMsg, "database") ||
		   strings.Contains(errMsg, "password") ||
		   strings.Contains(errMsg, "role") ||
		   strings.Contains(errMsg, "user") ||
		   strings.Contains(errMsg, "pq:") {
			banner = "PostgreSQL"
			common.LogDebug(fmt.Sprintf("PostgreSQL通过错误消息识别为服务: %s", target))
		} else {
			common.LogDebug(fmt.Sprintf("PostgreSQL无法通过错误消息识别为服务: %s", target))
			return &ScanResult{
				Success: false,
				Service: "postgresql", 
				Error:   fmt.Errorf("无法识别为PostgreSQL服务: %s", err.Error()),
			}
		}
	} else {
		banner = "PostgreSQL (连接成功)"
		common.LogDebug(fmt.Sprintf("PostgreSQL通过成功连接识别为服务: %s", target))
	}

	common.LogDebug(fmt.Sprintf("PostgreSQL服务识别成功: %s", target))
	common.LogSuccess(fmt.Sprintf("PostgreSQL %s %s", target, banner))

	return &ScanResult{
		Success: true,
		Service: "postgresql",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("postgresql", func() Plugin {
		return NewPostgreSQLPlugin()
	}, []int{5432, 5433, 5434})
}