package services

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"

	_ "github.com/sijms/go-ora/v2"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// OracleErrorType Oracle错误分类
type OracleErrorType int

const (
	OracleErrorAuth    OracleErrorType = iota // 认证错误 - 密码错误，不重试
	OracleErrorNetwork                         // 网络错误 - 连接问题，可重试
	OracleErrorUnknown                         // 未知错误
)

// OracleTestResult Oracle测试结果
type OracleTestResult struct {
	Success   bool
	ErrorType OracleErrorType
	Error     error
	Banner    string
}

type OraclePlugin struct {
	plugins.BasePlugin
}

// isOracleNetworkError 判断是否为Oracle网络错误
func isOracleNetworkError(err error) bool {
	if err == nil {
		common.LogDebug("Oracle错误分类: 错误为nil，非网络错误")
		return false
	}

	errStr := strings.ToLower(err.Error())
	common.LogDebug(fmt.Sprintf("Oracle网络错误检测: 原始错误='%s'", errStr))

	// Oracle网络错误关键词 - 更完善的列表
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
		// Oracle TNS网络错误
		"tns-12541", // TNS:no listener
		"tns-12514", // TNS:listener does not currently know of service
		"tns-12505", // TNS:listener does not currently know of SID
		"tns-12546", // TNS:permission denied
		"tns-12547", // TNS:lost contact
		"tns-12557", // TNS:protocol adapter not loadable
		"tns-12560", // TNS:protocol adapter error
		"tns-00507", // Connection closed
		"tns-00510", // Internal limit restriction exceeded
		"tns-00519", // Timeout occurred while waiting for a response
		"tns-00511", // No operations allowed after connection closed
		"tns-12502", // TNS:listener received no CONNECT_DATA from client
		"tns-12504", // TNS:listener was not given the SERVICE_NAME in CONNECT_DATA
		"tns-12520", // TNS:listener could not find available handler
		"tns-12521", // TNS:listener does not currently know of instance
		"tns-12525", // TNS:listener has not received client's request
		"tns-12533", // TNS:illegal ADDRESS parameters
		"tns-12535", // TNS:operation timed out
		"tns-12540", // TNS:internal limit restriction exceeded
		"tns-12542", // TNS:address already in use
		"tns-12549", // TNS:operating system resource quota exceeded
		"tns-12552", // TNS:operation was interrupted
		"tns-12571", // TNS:packet writer failure
		"tns-12574", // TNS:redirect denied
		"tns-12578", // TNS:wallet open failed
		// Oracle ORA网络错误
		"ora-12170", // TNS:Connect timeout occurred
		"ora-12171", // TNS:could not resolve connect identifier
		"ora-12154", // TNS:could not resolve the connect identifier specified
		"ora-12500", // TNS:listener failed to start a dedicated server process
		"ora-12537", // TNS:connection closed
		"ora-03135", // connection lost contact
		"ora-03113", // end-of-file on communication channel
		"ora-00020", // maximum number of processes exceeded
		"ora-12560", // TNS:protocol adapter error
		"ora-12505", // TNS:listener does not currently know of SID given in connect descriptor
		"ora-12514", // TNS:listener does not currently know of service requested
		"ora-12541", // TNS:no listener
		"ora-12545", // Connect failed because target host or object does not exist
		"ora-12546", // TNS:permission denied
		"ora-12547", // TNS:lost contact
		"ora-12170", // TNS:Connect timeout occurred
		"ora-00257", // archiver error. Connect internal only, until freed
		"ora-00600", // internal error code
		"ora-01034", // ORACLE not available
		"ora-01089", // immediate shutdown in progress
		"ora-03111", // break received on communication channel
		"ora-03114", // not connected to ORACLE
		"ora-12203", // TNS:unable to connect to destination
		"ora-28545", // error diagnosed by Net8 when connecting to an agent
	}

	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			common.LogDebug(fmt.Sprintf("Oracle网络错误匹配关键词: '%s'", keyword))
			return true
		}
	}

	common.LogDebug("Oracle错误分类: 未匹配到网络错误关键词")
	return false
}

// isOracleAuthError 判断是否为Oracle认证错误
func isOracleAuthError(err error) bool {
	if err == nil {
		common.LogDebug("Oracle错误分类: 错误为nil，非认证错误")
		return false
	}

	errStr := strings.ToLower(err.Error())
	common.LogDebug(fmt.Sprintf("Oracle认证错误检测: 原始错误='%s'", errStr))

	// Oracle认证错误关键词 - 更完善的列表
	authErrors := []string{
		// 基础认证错误
		"invalid username/password",
		"logon denied",
		"authentication failed",
		"permission denied",
		"unauthorized",
		"invalid credentials",
		"access denied",
		"login failed",
		"invalid password",
		"password incorrect",
		"bad password",
		"wrong password",

		// Oracle特定认证错误代码
		"ora-00988",  // 密码不正确
		"ora-01017",  // 用户名/密码无效；登录被拒绝
		"ora-01045",  // 用户缺少CREATE SESSION权限
		"ora-01918",  // 用户不存在
		"ora-01919",  // 角色不存在
		"ora-01920",  // 用户名冲突
		"ora-01988",  // 无效密码
		"ora-28000",  // 帐户被锁定
		"ora-28001",  // 密码已过期
		"ora-28002",  // 密码即将过期
		"ora-28003",  // 密码验证函数失败
		"ora-28007",  // 密码不能重用
		"ora-28008",  // 无效的旧密码
		"ora-28009",  // 连接为SYS应该使用SYSDBA或SYSOPER
		"ora-28040",  // 没有匹配的认证协议
		"ora-28043",  // 无效的bind credentials
		"ora-28221",  // REPLACE未进行认证
		"ora-28293",  // 用户已认证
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
		"access denied",
		"login",
		"password",
		"username",
		// Oracle ORA认证错误代码
		"ora-01017", // invalid username/password; logon denied
		"ora-01004", // default username feature not supported
		"ora-01005", // null password given
		"ora-01045", // user lacks CREATE SESSION privilege
		"ora-01918", // user does not exist
		"ora-01920", // user name conflicts with another user or role name
		"ora-01921", // role name conflicts with another user or role name
		"ora-28000", // the account is locked
		"ora-28001", // the password has expired
		"ora-28002", // the password will expire
		"ora-28003", // password verification for the specified password failed
		"ora-28007", // the password cannot be reused
		"ora-28008", // invalid old password
		"ora-28009", // connection to sys should be as sysdba or sysoper
		"ora-28011", // the account will expire soon
		"ora-28040", // No matching authentication protocol
		"ora-28043", // invalid bind credentials for DB connection
		"ora-28219", // password verification failed
		"ora-28220", // password verification function not specified
		"ora-01031", // insufficient privileges
		"ora-00942", // table or view does not exist (可能是权限问题)
		"ora-00950", // invalid DROP option
		"ora-00980", // synonym translation is no longer valid
		"ora-00990", // missing or invalid privilege
		"ora-01031", // insufficient privileges
		"ora-01435", // user does not exist
		"ora-01927", // cannot REVOKE privileges you did not grant
		"ora-01950", // no privileges on tablespace
		"ora-01952", // system privileges not granted
		"ora-01927", // cannot REVOKE privileges you did not grant
		"ora-28102", // policy already exists in SYS
		"ora-28103", // adding a policy to an object owned by SYS is not allowed
		"ora-28104", // input value for parameter is not valid
		"ora-28106", // input value for argument #2 is not valid
	}

	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			common.LogDebug(fmt.Sprintf("Oracle认证错误匹配关键词: '%s'", keyword))
			return true
		}
	}

	common.LogDebug("Oracle错误分类: 未匹配到认证错误关键词")
	return false
}

// classifyOracleError 分类Oracle错误
func classifyOracleError(err error) OracleErrorType {
	if err == nil {
		common.LogDebug("Oracle错误分类: 错误为nil，返回Unknown类型")
		return OracleErrorUnknown
	}

	common.LogDebug(fmt.Sprintf("Oracle开始错误分类: 错误='%s'", err.Error()))

	// 优先检查认证错误，因为认证错误通常更具体
	if isOracleAuthError(err) {
		common.LogDebug("Oracle错误分类结果: 认证错误 (OracleErrorAuth)")
		return OracleErrorAuth
	}

	if isOracleNetworkError(err) {
		common.LogDebug("Oracle错误分类结果: 网络错误 (OracleErrorNetwork)")
		return OracleErrorNetwork
	}

	common.LogDebug("Oracle错误分类结果: 未知错误 (OracleErrorUnknown)")
	return OracleErrorUnknown
}

func NewOraclePlugin() *OraclePlugin {
	return &OraclePlugin{
		BasePlugin: plugins.NewBasePlugin("oracle"),
	}
}



// testCredentialsConcurrently 并发测试多个凭据
func (p *OraclePlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("Oracle进入并发测试函数: %s", target))

	// 使用ModuleThreadNum控制并发度，Oracle默认20并发
	concurrency := common.ModuleThreadNum
	common.LogDebug(fmt.Sprintf("Oracle并发度配置: ModuleThreadNum=%d", concurrency))

	if concurrency <= 0 {
		concurrency = 20  // Oracle默认并发度
		common.LogDebug(fmt.Sprintf("Oracle使用默认并发度: %d", concurrency))
	}
	if concurrency > len(credentials) {
		originalConcurrency := concurrency
		concurrency = len(credentials)
		common.LogDebug(fmt.Sprintf("Oracle调整并发度(凭据数量限制): %d -> %d", originalConcurrency, concurrency))
	}

	common.LogDebug(fmt.Sprintf("Oracle并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
	// 创建工作协程池
	common.LogDebug(fmt.Sprintf("Oracle创建通道: 凭据通道容量=%d, 结果通道容量=%d", len(credentials), concurrency))
	credChan := make(chan plugins.Credential, len(credentials))
	resultChan := make(chan *ScanResult, concurrency)

	// 发送所有凭据到通道
	common.LogDebug(fmt.Sprintf("Oracle开始向通道发送凭据: %d个", len(credentials)))
	for i, cred := range credentials {
		common.LogDebug(fmt.Sprintf("Oracle发送凭据[%d]: %s:%s", i+1, cred.Username, cred.Password))
		credChan <- cred
	}
	close(credChan)
	common.LogDebug("Oracle凭据通道关闭完成")

	// 启动worker协程
	common.LogDebug(fmt.Sprintf("Oracle开始启动%d个worker协程", concurrency))
	for i := 0; i < concurrency; i++ {
		workerID := i + 1
		go func(id int) {
			common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 启动: %s", id, target))
			processedCount := 0
			for cred := range credChan {
				processedCount++
				common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 测试凭据[%d]: %s %s:%s", id, processedCount, target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 上下文取消: %s", id, target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "oracle",
						Error:   ctx.Err(),
					}
					return
				default:
					common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 上下文正常，继续测试: %s", id, target))
				}

				// 带重试机制的凭据测试
				maxRetries := 3
				retryDelay := 1 * time.Second
				common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 开始测试凭据: maxRetries=%d, retryDelay=%s", id, maxRetries, retryDelay))
				
				for attempt := 0; attempt < maxRetries; attempt++ {
					common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 尝试次数[%d/%d]: %s %s:%s", id, attempt+1, maxRetries, target, cred.Username, cred.Password))
					// 测试凭据
					testResult := p.testCredential(ctx, info, cred)
					
					if testResult != nil && testResult.Success {
						// Oracle认证成功
						common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 认证成功: %s %s:%s", id, target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("Oracle %s %s:%s", target, cred.Username, cred.Password))

						successResult := &ScanResult{
							Success:  true,
							Service:  "oracle",
							Username: cred.Username,
							Password: cred.Password,
							Banner:   testResult.Banner,
						}
						common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 返回成功结果: %s", id, target))
						resultChan <- successResult
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 测试失败，分析错误类型: %v", id, testResult.ErrorType))
						if testResult.ErrorType == OracleErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 认证失败(密码错误)，不重试: %s %s:%s", id, target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == OracleErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 网络错误(重试 %d/%d): %s %s:%s, 错误: %v", id, attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 开始重试等待: %s", id, retryDelay))
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 上下文取消，停止重试: %s", id, target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "oracle",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 重试等待完成，继续下次尝试: %s", id, target))
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 网络错误(重试失败): %s %s:%s, 错误: %v", id, target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 未知错误，不重试: %s %s:%s, 错误: %v", id, target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Oracle Worker[%d] 完成，已处理%d个凭据: %s", id, processedCount, target))
			resultChan <- nil
		}(workerID)
	}

	// 收集结果
	common.LogDebug(fmt.Sprintf("Oracle开始收集%d个worker结果: %s", concurrency, target))
	completedWorkers := 0
	for i := 0; i < concurrency; i++ {
		common.LogDebug(fmt.Sprintf("Oracle等待Worker结果[%d/%d]: %s", i+1, concurrency, target))
		select {
		case result := <-resultChan:
			completedWorkers++
			common.LogDebug(fmt.Sprintf("Oracle收到Worker结果[%d/%d]: success=%v", completedWorkers, concurrency, result != nil && result.Success))
			if result != nil {
				if result.Success {
					// 找到有效凭据，立即返回
					common.LogDebug(fmt.Sprintf("Oracle找到有效凭据，立即返回: %s %s:%s", target, result.Username, result.Password))
					return result
				}
				// 错误结果，继续等待其他结果
				common.LogDebug(fmt.Sprintf("Oracle收到错误结果，继续等待: %v", result.Error))
			} else {
				common.LogDebug("Oracle收到空结果（Worker未找到有效凭据）")
			}
		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("Oracle结果收集过程中上下文取消: %s", target))
			return &ScanResult{
				Success: false,
				Service: "oracle",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("Oracle暴力破解完成，所有%d个worker完成，未发现弱密码: %s", completedWorkers, target))
	return &ScanResult{
		Success: false,
		Service: "oracle",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *OraclePlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("Oracle扫描开始: %s", target))

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("Oracle暴力破解已禁用，仅进行服务识别: %s", target))
		result := p.identifyService(ctx, info)
		common.LogDebug(fmt.Sprintf("Oracle服务识别结果: success=%v", result != nil && result.Success))
		return result
	}

	common.LogDebug(fmt.Sprintf("Oracle开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogDebug(fmt.Sprintf("Oracle检测到未授权访问: %s", target))
		common.LogSuccess(fmt.Sprintf("Oracle %s %s", target, result.Banner))
		return result
	}
	common.LogDebug(fmt.Sprintf("Oracle未检测到未授权访问，继续暴力破解: %s", target))

	common.LogDebug(fmt.Sprintf("Oracle开始生成凭据: %s", target))
	credentials := GenerateCredentials("oracle")
	common.LogDebug(fmt.Sprintf("Oracle生成凭据完成: %d个", len(credentials)))
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("Oracle没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "oracle",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("Oracle开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))

	// 使用多线程并发测试凭据
	result := p.testCredentialsConcurrently(ctx, info, credentials)
	common.LogDebug(fmt.Sprintf("Oracle扫描完成: %s, success=%v", target, result != nil && result.Success))
	return result
}









// testCredential 测试Oracle凭据，返回详细结果用于并发处理
func (p *OraclePlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *OracleTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("Oracle开始单个凭据测试: %s %s:%s", target, cred.Username, cred.Password))

	// 检查发包限制
	common.LogDebug(fmt.Sprintf("Oracle检查发包限制: %s", target))
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Oracle连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Oracle发包限制阻止连接: %s", target))
		return &OracleTestResult{
			Success:   false,
			ErrorType: OracleErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
			Banner:    "",
		}
	}
	common.LogDebug(fmt.Sprintf("Oracle发包限制检查通过: %s", target))

	common.LogDebug(fmt.Sprintf("Oracle开始连接: %s %s:%s", target, cred.Username, cred.Password))

	// 使用go-ora驱动进行真实Oracle连接测试
	common.LogDebug(fmt.Sprintf("Oracle构建连接字符串: %s", target))

	// 构建Oracle连接字符串 (go-ora格式)
	// oracle://user:password@host:port/service_name
	// 尝试常见的服务名
	serviceNames := []string{"ORCL", "XE", "XEPDB1", target}

	for _, serviceName := range serviceNames {
		common.LogDebug(fmt.Sprintf("Oracle尝试服务名: %s", serviceName))
		connStr := fmt.Sprintf("oracle://%s:%s@%s/%s", cred.Username, cred.Password, target, serviceName)
		common.LogDebug(fmt.Sprintf("Oracle连接字符串构建完成: oracle://%s:***@%s/%s", cred.Username, target, serviceName))

		// 创建连接上下文
		common.LogDebug(fmt.Sprintf("Oracle创建连接上下文: timeout=%ds", common.Timeout))
		connectCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
		defer cancel()

		// 尝试连接Oracle数据库
		common.LogDebug(fmt.Sprintf("Oracle开始数据库连接: %s %s:%s", target, cred.Username, cred.Password))
		db, err := sql.Open("oracle", connStr)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Oracle连接创建失败: %s, 服务名: %s, 错误: %v", target, serviceName, err))
			continue
		}
		defer db.Close()

		// 设置连接参数
		common.LogDebug(fmt.Sprintf("Oracle配置连接池: MaxOpenConns=1, MaxIdleConns=0"))
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(0)
		db.SetConnMaxLifetime(time.Duration(common.Timeout) * time.Second)

		// 尝试ping数据库
		common.LogDebug(fmt.Sprintf("Oracle开始ping测试: %s %s:%s", target, cred.Username, cred.Password))
		err = db.PingContext(connectCtx)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Oracle ping失败: %s, 服务名: %s, 错误: %v", target, serviceName, err))
			common.LogDebug(fmt.Sprintf("Oracle开始错误分类: %v", err))
			errorType := classifyOracleError(err)
			common.LogDebug(fmt.Sprintf("Oracle错误类型: %v", errorType))

			// 如果是认证错误，直接返回失败
			if errorType == OracleErrorAuth {
				common.LogDebug(fmt.Sprintf("Oracle认证失败: %s %s:%s", target, cred.Username, cred.Password))
				return &OracleTestResult{
					Success:   false,
					ErrorType: errorType,
					Error:     err,
					Banner:    fmt.Sprintf("Oracle Database (服务名: %s)", serviceName),
				}
			}
			// 网络错误继续尝试下一个服务名
			continue
		}

		// 连接成功，尝试执行简单查询验证
		common.LogDebug(fmt.Sprintf("Oracle ping成功，开始查询测试: %s %s:%s", target, cred.Username, cred.Password))
		var version string
		err = db.QueryRowContext(connectCtx, "SELECT BANNER FROM V$VERSION WHERE ROWNUM = 1").Scan(&version)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Oracle版本查询失败: %s, 错误: %v", target, err))
			// 即使版本查询失败，ping成功也说明认证通过
			version = "Oracle Database"
		}

		common.LogDebug(fmt.Sprintf("Oracle认证成功: %s %s:%s, 版本: %s", target, cred.Username, cred.Password, version))
		common.IncrementTCPSuccessPacketCount()
		return &OracleTestResult{
			Success:   true,
			ErrorType: OracleErrorUnknown,
			Error:     nil,
			Banner:    fmt.Sprintf("%s (服务名: %s)", version, serviceName),
		}
	}

	// 所有服务名都失败
	common.LogDebug(fmt.Sprintf("Oracle所有服务名测试失败: %s %s:%s", target, cred.Username, cred.Password))
	common.IncrementTCPFailedPacketCount()
	return &OracleTestResult{
		Success:   false,
		ErrorType: OracleErrorNetwork,
		Error:     fmt.Errorf("无法连接到Oracle数据库，所有服务名均失败"),
		Banner:    "",
	}
}

// testUnauthorizedAccess 测试Oracle未授权访问
func (p *OraclePlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("Oracle进入未授权访问检测函数: %s", target))

	// 检查发包限制
	common.LogDebug(fmt.Sprintf("Oracle未授权检测 - 检查发包限制: %s", target))
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Oracle未授权检测 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Oracle未授权检测被发包限制阻止: %s", target))
		return nil
	}
	common.LogDebug(fmt.Sprintf("Oracle未授权检测 - 发包限制检查通过: %s", target))

	common.LogDebug(fmt.Sprintf("Oracle开始未授权访问检测: %s", target))
	
	// 多种未授权访问检测方式
	common.LogDebug(fmt.Sprintf("Oracle未授权检测方式1: 基础TCP连接测试 %s", target))

	// 测试TCP连接
	common.LogDebug(fmt.Sprintf("Oracle测试基础TCP连接: %s, timeout=%ds", target, common.Timeout))
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Oracle未授权检测TCP连接失败: %s, 错误: %v", target, err))
		common.LogDebug(fmt.Sprintf("Oracle未授权检测结论: 服务不可达，返回null"))
		return nil
	}
	defer conn.Close()

	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("Oracle TCP连接成功: %s", target))
	common.LogDebug(fmt.Sprintf("Oracle检测到Oracle服务在端口%s上运行", info.Ports))
	
	// 使用go-ora驱动进行实际的未授权访问检测
	common.LogDebug(fmt.Sprintf("Oracle开始真实未授权访问检测: %s", target))

	// Oracle未授权访问检测方式2: 默认账户检测
	common.LogDebug(fmt.Sprintf("Oracle未授权检测方式2: 默认账户检测 %s", target))
	defaultAccounts := []plugins.Credential{
		// 常见的Oracle默认账户
		{Username: "", Password: ""},           // 空密码
		{Username: "scott", Password: "tiger"}, // 经典默认账户
		{Username: "sys", Password: ""},        // sys空密码
		{Username: "sys", Password: "sys"},     // sys默认密码
		{Username: "system", Password: ""},     // system空密码
		{Username: "system", Password: "manager"}, // system默认密码
		{Username: "oracle", Password: "oracle"},  // oracle用户
		{Username: "admin", Password: ""},         // admin空密码
		{Username: "admin", Password: "admin"},    // admin默认密码
		{Username: "test", Password: "test"},      // 测试账户
	}

	common.LogDebug(fmt.Sprintf("Oracle检测%d个默认账户: %s", len(defaultAccounts), target))
	for i, cred := range defaultAccounts {
		common.LogDebug(fmt.Sprintf("Oracle测试默认账户[%d/%d]: %s:%s", i+1, len(defaultAccounts), cred.Username, cred.Password))

		result := p.testCredential(ctx, info, cred)
		if result != nil && result.Success {
			common.LogSuccess(fmt.Sprintf("Oracle %s 未授权访问 - 默认账户: %s:%s", target, cred.Username, cred.Password))
			return &ScanResult{
				Success:  true,
				Service:  "oracle",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   fmt.Sprintf("未授权访问 - %s", result.Banner),
			}
		}

		// 如果是认证错误，继续测试下一个账户
		if result != nil && result.ErrorType == OracleErrorAuth {
			common.LogDebug(fmt.Sprintf("Oracle默认账户认证失败: %s:%s", cred.Username, cred.Password))
			continue
		}

		// 如果是网络错误，停止检测
		if result != nil && result.ErrorType == OracleErrorNetwork {
			common.LogDebug(fmt.Sprintf("Oracle网络错误，停止未授权检测: %v", result.Error))
			break
		}
	}

	// 检测常见的Oracle未授权配置
	common.LogDebug(fmt.Sprintf("Oracle未授权检测方式3: 端口声纹检测 %s", target))
	if p.checkOraclePortSignature(target) {
		common.LogDebug(fmt.Sprintf("Oracle检测到典型Oracle端口特征: %s", target))
		// 这里可以添加更多检测逻辑
	}

	// 如果能建立TCP连接，说明Oracle服务可能在运行
	// 但由于驱动限制，无法进一步检测是否存在未授权访问
	common.LogDebug(fmt.Sprintf("Oracle检测到服务响应，但无法验证未授权访问: %s", target))
	common.LogDebug(fmt.Sprintf("Oracle未授权检测结论: 需要安装驱动进行进一步检测: %s", target))

	// 未授权访问检测小结
	common.LogDebug(fmt.Sprintf("Oracle未授权访问检测完成: %s, 结果: 未检测到明显的未授权访问", target))

	return nil
}

// checkOraclePortSignature 检查Oracle端口特征
func (p *OraclePlugin) checkOraclePortSignature(target string) bool {
	common.LogDebug(fmt.Sprintf("Oracle检查端口特征: %s", target))
	// 这里可以添加Oracle特定的端口检测逻辑
	// 例如发送TNS接继包等
	common.LogDebug(fmt.Sprintf("Oracle端口特征检测: 当前为模拟实现"))
	return false
}

func (p *OraclePlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	common.LogDebug(fmt.Sprintf("Oracle进入服务识别函数: %s", target))

	common.LogDebug(fmt.Sprintf("Oracle开始服务识别: %s", target))

	// 检查发包限制
	common.LogDebug(fmt.Sprintf("Oracle服务识别 - 检查发包限制: %s", target))
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Oracle识别 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("Oracle服务识别被发包限制阻止: %s", target))
		return &ScanResult{
			Success: false,
			Service: "oracle",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}
	common.LogDebug(fmt.Sprintf("Oracle服务识别 - 发包限制检查通过: %s", target))

	common.LogDebug(fmt.Sprintf("Oracle尝试TCP连接进行服务识别: %s, timeout=%ds", target, common.Timeout))

	// 尝试TCP连接
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Oracle服务识别连接失败: %s, 错误: %v", target, err))
		common.LogDebug(fmt.Sprintf("Oracle服务识别结论: 端口不可达，非Oracle服务"))
		return &ScanResult{
			Success: false,
			Service: "oracle",
			Error:   err,
		}
	}
	defer conn.Close()

	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("Oracle TCP连接成功，服务可能存在: %s", target))
	common.LogDebug(fmt.Sprintf("Oracle TCP成功包计数器增加"))
	
	// 由于Oracle驱动未安装，只能基于TCP连接判断
	common.LogDebug(fmt.Sprintf("Oracle生成服务识别banner信息: %s", target))
	banner := "Oracle (驱动未安装，仅TCP连接成功)"
	common.LogDebug(fmt.Sprintf("Oracle服务识别成功: %s, banner: %s", target, banner))
	common.LogDebug(fmt.Sprintf("Oracle建议: 在生产环境中安装Oracle驱动获取更详细的服务信息"))
	common.LogSuccess(fmt.Sprintf("Oracle %s %s", target, banner))

	result := &ScanResult{
		Success: true,
		Service: "oracle",
		Banner:  banner,
	}
	common.LogDebug(fmt.Sprintf("Oracle服务识别完成: %s, 返回成功结果", target))
	return result
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("oracle", func() Plugin {
		return NewOraclePlugin()
	}, []int{1521, 1522, 1525})
}