package services

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "github.com/denisenkom/go-mssqldb"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// MSSQLErrorType MSSQL错误分类
type MSSQLErrorType int

const (
	MSSQLErrorAuth    MSSQLErrorType = iota // 认证错误 - 密码错误，不重试
	MSSQLErrorNetwork                       // 网络错误 - 连接问题，可重试
	MSSQLErrorUnknown                       // 未知错误
)

// MSSQLTestResult MSSQL测试结果
type MSSQLTestResult struct {
	Client    *sql.DB
	ErrorType MSSQLErrorType
	Error     error
}

// isMSSQLNetworkError 判断是否为MSSQL网络错误
func isMSSQLNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// MSSQL网络错误关键词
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
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isMSSQLAuthError 判断是否为MSSQL认证错误
func isMSSQLAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// MSSQL认证错误关键词
	authErrors := []string{
		"login failed",
		"password incorrect",
		"authentication failed",
		"invalid credentials",
		"access denied",
		"invalid login",
		"invalid user",
		"invalid password",
		"bad login",
		"authentication failure",
		"login error",
		"credential",
		"user login failed",
		"logon failure",
		"account locked",
		"user not found",
		"invalid account",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyMSSQLError 分类MSSQL错误
func classifyMSSQLError(err error) MSSQLErrorType {
	if err == nil {
		return MSSQLErrorUnknown
	}
	
	if isMSSQLAuthError(err) {
		return MSSQLErrorAuth
	}
	
	if isMSSQLNetworkError(err) {
		return MSSQLErrorNetwork
	}
	
	return MSSQLErrorUnknown
}

type MSSQLPlugin struct {
	plugins.BasePlugin
}

func NewMSSQLPlugin() *MSSQLPlugin {
	return &MSSQLPlugin{
		BasePlugin: plugins.NewBasePlugin("mssql"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *MSSQLPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，MSSQL默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // MSSQL默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("MSSQL并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("MSSQL测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("MSSQL上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "mssql", 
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
						// MSSQL认证成功，关闭连接
						testResult.Client.Close()
						
						common.LogDebug(fmt.Sprintf("MSSQL认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("MSSQL %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "mssql",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == MSSQLErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("MSSQL认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == MSSQLErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("MSSQL网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("MSSQL上下文取消，停止重试: %s", target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "mssql",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("MSSQL网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("MSSQL未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("MSSQL worker完成: %s", target))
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
				Service: "mssql",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("MSSQL暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "mssql",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}



func (p *MSSQLPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("MSSQL暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	common.LogDebug(fmt.Sprintf("MSSQL开始生成凭据: %s", target))
	credentials := GenerateCredentials("mssql")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("MSSQL没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "mssql",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("MSSQL开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


// testCredential 测试MSSQL凭据，返回详细结果用于并发处理
func (p *MSSQLPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *MSSQLTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("MSSQL连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("MSSQL发包限制阻止连接: %s", target))
		return &MSSQLTestResult{
			Client:    nil,
			ErrorType: MSSQLErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("MSSQL开始连接: %s %s:%s", target, cred.Username, cred.Password))
	
	connStr := fmt.Sprintf("server=%s;user id=%s;password=%s;port=%s;database=master;connection timeout=%d",
		info.Host, cred.Username, cred.Password, info.Ports, common.Timeout)

	common.LogDebug(fmt.Sprintf("MSSQL尝试打开数据库连接: %s", target))
	db, err := sql.Open("mssql", connStr)
	if err != nil {
		common.LogDebug(fmt.Sprintf("MSSQL打开连接失败: %s, 错误: %v", target, err))
		errorType := classifyMSSQLError(err)
		return &MSSQLTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	common.LogDebug(fmt.Sprintf("MSSQL设置连接参数: %s", target))
	db.SetConnMaxLifetime(time.Duration(common.Timeout) * time.Second)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	common.LogDebug(fmt.Sprintf("MSSQL开始ping测试: %s", target))
	err = db.PingContext(pingCtx)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		db.Close()
		common.LogDebug(fmt.Sprintf("MSSQLping失败: %s, 错误: %v", target, err))
		errorType := classifyMSSQLError(err)
		return &MSSQLTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	
	// 连接成功，计数TCP成功包
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("MSSQLping成功: %s", target))

	return &MSSQLTestResult{
		Client:    db,
		ErrorType: MSSQLErrorUnknown, // 成功时错误类型无意义
		Error:     nil,
	}
}







func (p *MSSQLPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("MSSQL开始服务识别: %s", target))

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("MSSQL识别 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("MSSQL服务识别被发包限制阻止: %s", target))
		return &ScanResult{
			Success: false,
			Service: "mssql",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	connStr := fmt.Sprintf("server=%s;user id=invalid;password=invalid;port=%s;database=master;connection timeout=%d",
		info.Host, info.Ports, common.Timeout)

	common.LogDebug(fmt.Sprintf("MSSQL使用无效凭据进行服务识别: %s", target))
	db, err := sql.Open("mssql", connStr)
	if err != nil {
		common.LogDebug(fmt.Sprintf("MSSQL服务识别失败(打开连接): %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "mssql",
			Error:   err,
		}
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	common.LogDebug(fmt.Sprintf("MSSQL服务识别开始ping测试: %s", target))
	err = db.PingContext(pingCtx)
	
	// 统计包数量
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("MSSQL服务识别ping失败: %s, 错误: %v", target, err))
	} else {
		common.IncrementTCPSuccessPacketCount()
		common.LogDebug(fmt.Sprintf("MSSQL服务识别ping成功: %s", target))
	}
	
	var banner string
	if err != nil && (strings.Contains(strings.ToLower(err.Error()), "login failed") ||
					 strings.Contains(strings.ToLower(err.Error()), "mssql") ||
					 strings.Contains(strings.ToLower(err.Error()), "sql server")) {
		banner = "MSSQL"
		common.LogDebug(fmt.Sprintf("MSSQL通过错误信息识别为服务: %s", target))
	} else if err == nil {
		banner = "MSSQL"
		common.LogDebug(fmt.Sprintf("MSSQL通过成功连接识别为服务: %s", target))
	} else {
		common.LogDebug(fmt.Sprintf("MSSQL无法识别为服务: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "mssql",
			Error:   fmt.Errorf("无法识别为MSSQL服务"),
		}
	}

	common.LogDebug(fmt.Sprintf("MSSQL服务识别成功: %s", target))
	common.LogSuccess(fmt.Sprintf("MSSQL %s %s", target, banner))

	return &ScanResult{
		Success: true,
		Service: "mssql",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("mssql", func() Plugin {
		return NewMSSQLPlugin()
	}, []int{1433, 1434})
}