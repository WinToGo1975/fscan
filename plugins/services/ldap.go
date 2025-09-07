package services

import (
	"context"
	"fmt"
	"strings"
	"time"

	ldaplib "github.com/go-ldap/ldap/v3"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// LDAPErrorType LDAP错误分类
type LDAPErrorType int

const (
	LDAPErrorAuth    LDAPErrorType = iota // 认证错误 - 密码错误，不重试
	LDAPErrorNetwork                      // 网络错误 - 连接问题，可重试
	LDAPErrorUnknown                      // 未知错误
)

// LDAPTestResult LDAP测试结果
type LDAPTestResult struct {
	Client    *ldaplib.Conn
	ErrorType LDAPErrorType
	Error     error
}

// isLDAPNetworkError 判断是否为LDAP网络错误
func isLDAPNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// LDAP网络错误关键词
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
		"ldap: connection lost",
		"ldap: connection error",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isLDAPAuthError 判断是否为LDAP认证错误
func isLDAPAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// LDAP认证错误关键词
	authErrors := []string{
		"invalid credentials",
		"authentication failed",
		"bind failed",
		"ldap result code",
		"invalid dn",
		"no such object",
		"ldapresultcodeauth",
		"invalid username or password",
		"login failed",
		"access denied",
		"unauthorized",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyLDAPError 分类LDAP错误
func classifyLDAPError(err error) LDAPErrorType {
	if err == nil {
		return LDAPErrorUnknown
	}
	
	if isLDAPAuthError(err) {
		return LDAPErrorAuth
	}
	
	if isLDAPNetworkError(err) {
		return LDAPErrorNetwork
	}
	
	return LDAPErrorUnknown
}

type LDAPPlugin struct {
	plugins.BasePlugin
}

func NewLDAPPlugin() *LDAPPlugin {
	return &LDAPPlugin{
		BasePlugin: plugins.NewBasePlugin("ldap"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *LDAPPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，LDAP默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // LDAP默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("LDAP并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("LDAP测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("LDAP上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "ldap", 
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
						// LDAP认证成功，关闭连接
						testResult.Client.Close()
						
						common.LogDebug(fmt.Sprintf("LDAP认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("LDAP %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "ldap",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == LDAPErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("LDAP认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == LDAPErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("LDAP网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("LDAP上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "ldap",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("LDAP网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("LDAP未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("LDAP worker完成: %s", target))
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
				Service: "ldap",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("LDAP暴力破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "ldap",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *LDAPPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	credentials := plugins.GenerateCredentials("ldap")
	if len(credentials) == 0 {
		return &plugins.Result{
			Success: false,
			Service: "ldap",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

func (p *LDAPPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *LDAPTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("LDAP连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("LDAP发包限制阻止连接: %s", target))
		return &LDAPTestResult{
			Client:    nil,
			ErrorType: LDAPErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	conn, err := p.connectLDAP(ctx, info, cred)
	if err != nil {
		common.LogDebug(fmt.Sprintf("LDAP连接失败: %s, 错误: %v", target, err))
		errorType := classifyLDAPError(err)
		return &LDAPTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	common.LogDebug(fmt.Sprintf("LDAP连接成功，开始测试凭据: %s %s:%s", target, cred.Username, cred.Password))

	// 尝试多种DN格式进行绑定测试
	dnFormats := []string{
		fmt.Sprintf("cn=%s,dc=example,dc=com", cred.Username),          // 标准格式
		fmt.Sprintf("uid=%s,dc=example,dc=com", cred.Username),         // uid格式
		fmt.Sprintf("cn=%s,ou=users,dc=example,dc=com", cred.Username), // ou格式
		cred.Username, // 直接用户名（某些配置）
	}

	for i, dn := range dnFormats {
		common.LogDebug(fmt.Sprintf("LDAP尝试DN格式 %d/%d: %s", i+1, len(dnFormats), dn))
		
		if err := conn.Bind(dn, cred.Password); err == nil {
			common.LogDebug(fmt.Sprintf("LDAP绑定成功: %s，DN: %s", target, dn))
			return &LDAPTestResult{
				Client:    conn,
				ErrorType: LDAPErrorUnknown, // 成功时错误类型无意义
				Error:     nil,
			}
		}
		
		common.LogDebug(fmt.Sprintf("LDAP绑定失败: %s，DN: %s, 错误: %v", target, dn, err))
		
		// 分类最后一个绑定错误
		if i == len(dnFormats)-1 {
			errorType := classifyLDAPError(err)
			return &LDAPTestResult{
				Client:    nil,
				ErrorType: errorType,
				Error:     err,
			}
		}
	}

	// 理论上不应该到达这里
	return &LDAPTestResult{
		Client:    nil,
		ErrorType: LDAPErrorUnknown,
		Error:     fmt.Errorf("所有DN格式都失败"),
	}
}

func (p *LDAPPlugin) connectLDAP(ctx context.Context, info *common.HostInfo, creds plugins.Credential) (*ldaplib.Conn, error) {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	var conn *ldaplib.Conn
	var err error
	
	common.LogDebug(fmt.Sprintf("LDAP尝试连接: %s", target))
	
	if info.Ports == "636" {
		common.LogDebug(fmt.Sprintf("LDAP使用TLS连接: %s", target))
		conn, err = ldaplib.DialTLS("tcp", target, nil)
	} else {
		common.LogDebug(fmt.Sprintf("LDAP使用普通连接: %s", target))
		conn, err = ldaplib.Dial("tcp", target)
	}
	
	// 统计包数量
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("LDAP连接失败: %s, 错误: %v", target, err))
	} else {
		common.IncrementTCPSuccessPacketCount()
		common.LogDebug(fmt.Sprintf("LDAP连接建立成功: %s", target))
	}
	
	return conn, err
}

func (p *LDAPPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("LDAP识别 %s 受限: %s", target, reason))
		return &plugins.Result{
			Success: false,
			Service: "ldap",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	conn, err := p.connectLDAP(ctx, info, plugins.Credential{})
	if err != nil {
		return &plugins.Result{
			Success: false,
			Service: "ldap",
			Error:   err,
		}
	}
	defer conn.Close()

	banner := "LDAP"
	common.LogSuccess(fmt.Sprintf("LDAP %s %s", target, banner))
	return &plugins.Result{
		Success: true,
		Service: "ldap",
		Banner:  banner,
	}
}

func init() {
	plugins.RegisterWithPorts("ldap", func() plugins.Plugin {
		return NewLDAPPlugin()
	}, []int{389, 636, 3268, 3269})
}