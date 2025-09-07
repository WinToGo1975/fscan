package services

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gocql/gocql"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// CassandraErrorType Cassandra错误分类
type CassandraErrorType int

const (
	CassandraErrorAuth    CassandraErrorType = iota // 认证错误 - 密码错误，不重试
	CassandraErrorNetwork                             // 网络错误 - 连接问题，可重试
	CassandraErrorUnknown                             // 未知错误
)

// CassandraTestResult Cassandra测试结果
type CassandraTestResult struct {
	Session   *gocql.Session
	ErrorType CassandraErrorType
	Error     error
}

// isCassandraNetworkError 判断是否为网络错误
func isCassandraNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// 网络错误关键词
	networkErrors := []string{
		"connection refused",
		"timeout",
		"connection reset by peer",
		"broken pipe",
		"dial tcp",
		"no route to host",
		"network unreachable",
		"connection timed out",
		"i/o timeout",
		"connection aborted",
		"host is down",
		"operation timed out",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isCassandraAuthError 判断是否为认证错误
func isCassandraAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// 认证错误关键词
	authErrors := []string{
		"authentication failed",
		"bad credentials",
		"invalid credentials",
		"username and/or password are incorrect",
		"unauthorized",
		"access denied",
		"permission denied",
		"authentication required",
		"invalid username or password",
		"authentication error",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyCassandraError 分类Cassandra错误
func classifyCassandraError(err error) CassandraErrorType {
	if err == nil {
		return CassandraErrorUnknown
	}
	
	if isCassandraAuthError(err) {
		return CassandraErrorAuth
	}
	
	if isCassandraNetworkError(err) {
		return CassandraErrorNetwork
	}
	
	return CassandraErrorUnknown
}

type CassandraPlugin struct {
	plugins.BasePlugin
}

func NewCassandraPlugin() *CassandraPlugin {
	return &CassandraPlugin{
		BasePlugin: plugins.NewBasePlugin("cassandra"),
	}
}



func (p *CassandraPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	// 第一步：尝试无认证连接
	common.LogDebug(fmt.Sprintf("Cassandra尝试无认证连接: %s", fmt.Sprintf("%s:%s", info.Host, info.Ports)))
	noAuthResult := p.tryNoAuthConnection(ctx, info)
	if noAuthResult != nil && noAuthResult.Success {
		return noAuthResult
	}

	// 第二步：如果无认证失败，进行暴力破解
	credentials := GenerateCredentials("cassandra")
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "cassandra",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("Cassandra无认证失败，开始暴力破解: %s", fmt.Sprintf("%s:%s", info.Host, info.Ports)))
	// 使用并发版本测试凭据
	result := p.testCredentialsConcurrently(ctx, info, credentials)
	if result != nil {
		return result
	}

	return &ScanResult{
		Success: false,
		Service: "cassandra",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *CassandraPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // 默认并发度，Cassandra可以承受更高并发
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("Cassandra并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("Cassandra测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Cassandra上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "cassandra", 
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
					
					if result.Session != nil {
						// Cassandra认证成功，关闭session
						result.Session.Close()
						
						common.LogDebug(fmt.Sprintf("Cassandra认证成功: %s %s:%s", target, cred.Username, cred.Password))
						// 记录成功发现弱密码
						common.LogSuccess(fmt.Sprintf("Cassandra %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "cassandra",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if result.ErrorType == CassandraErrorAuth {
						// 认证错误，不重试
						common.LogDebug(fmt.Sprintf("Cassandra认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
						break
					} else if result.ErrorType == CassandraErrorNetwork {
						// 网络错误，可以重试
						if attempt < maxRetries-1 {
							common.LogDebug(fmt.Sprintf("Cassandra网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, result.Error))
							
							// 检查Context是否被取消
							select {
							case <-ctx.Done():
								common.LogDebug(fmt.Sprintf("Cassandra上下文取消，停止重试: %s", target))
								resultChan <- &ScanResult{
									Success: false,
									Service: "cassandra",
									Error:   ctx.Err(),
								}
								return
							case <-time.After(retryDelay):
								// 继续下次重试
							}
						} else {
							// 重试次数用完
							common.LogDebug(fmt.Sprintf("Cassandra网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						}
					} else {
						// 未知错误，不重试
						common.LogDebug(fmt.Sprintf("Cassandra未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						break
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Cassandra worker完成: %s", target))
			resultChan <- nil
		}()
	}

	// 收集结果
	for i := 0; i < concurrency; i++ {
		select {
		case result := <-resultChan:
			if result != nil && result.Success {
				common.LogDebug(fmt.Sprintf("Cassandra并发暴力破解完成(成功): %s", target))
				return result
			}
		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("Cassandra并发暴力破解被取消: %s", target))
			return &ScanResult{
				Success: false,
				Service: "cassandra",
				Error:   ctx.Err(),
			}
		}
	}

	common.LogDebug(fmt.Sprintf("Cassandra并发暴力破解完成(失败): %s", target))
	return nil
}

func (p *CassandraPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *CassandraTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("Cassandra发包限制阻止连接: %s", target))
		return &CassandraTestResult{
			Session:   nil,
			ErrorType: CassandraErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}
	
	port, err := strconv.Atoi(info.Ports)
	if err != nil {
		return &CassandraTestResult{
			Session:   nil,
			ErrorType: CassandraErrorUnknown,
			Error:     fmt.Errorf("无效端口号: %s", info.Ports),
		}
	}

	common.LogDebug(fmt.Sprintf("Cassandra连接测试开始: %s %s:%s", target, cred.Username, cred.Password))

	cluster := gocql.NewCluster(info.Host)
	cluster.Port = port
	timeout := time.Duration(common.Timeout) * time.Second
	cluster.Timeout = timeout
	cluster.ConnectTimeout = timeout

	if cred.Username != "" || cred.Password != "" {
		cluster.Authenticator = gocql.PasswordAuthenticator{
			Username: cred.Username,
			Password: cred.Password,
		}
		common.LogDebug(fmt.Sprintf("Cassandra使用认证: %s %s", target, cred.Username))
	} else {
		common.LogDebug(fmt.Sprintf("Cassandra无认证连接: %s", target))
	}

	session, err := cluster.CreateSession()
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		errorType := classifyCassandraError(err)
		common.LogDebug(fmt.Sprintf("Cassandra连接失败: %s %s:%s, 错误类型: %d, 错误: %v", target, cred.Username, cred.Password, errorType, err))
		return &CassandraTestResult{
			Session:   nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("Cassandra连接成功: %s %s:%s", target, cred.Username, cred.Password))

	// 测试基本查询 - 使用简单的字符串查询避免timeuuid解析问题
	var dummy string
	err = session.Query("SELECT cluster_name FROM system.local").WithContext(ctx).Scan(&dummy)
	if err != nil {
		session.Close()
		errorType := classifyCassandraError(err)
		common.LogDebug(fmt.Sprintf("Cassandra查询失败: %s %s:%s, 错误类型: %d, 错误: %v", target, cred.Username, cred.Password, errorType, err))
		return &CassandraTestResult{
			Session:   nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	common.LogDebug(fmt.Sprintf("Cassandra认证和查询成功: %s %s:%s", target, cred.Username, cred.Password))
	return &CassandraTestResult{
		Session:   session,
		ErrorType: CassandraErrorUnknown,
		Error:     nil,
	}
}



func (p *CassandraPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("Cassandra识别发包限制: %s - %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "cassandra",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}
	
	port, err := strconv.Atoi(info.Ports)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "cassandra",
			Error:   fmt.Errorf("无效的端口号: %s", info.Ports),
		}
	}

	common.LogDebug(fmt.Sprintf("Cassandra服务识别开始: %s", target))
	
	cluster := gocql.NewCluster(info.Host)
	cluster.Port = port
	timeout := time.Duration(common.Timeout) * time.Second
	cluster.Timeout = timeout
	cluster.ConnectTimeout = timeout

	session, err := cluster.CreateSession()
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Cassandra服务识别连接失败: %s, 错误: %v", target, err))
		
		if strings.Contains(strings.ToLower(err.Error()), "authentication") {
			banner := "Cassandra (需要认证)"
			common.LogSuccess(fmt.Sprintf("Cassandra %s %s", target, banner))
			common.LogDebug(fmt.Sprintf("Cassandra服务识别完成(需要认证): %s", target))
			return &ScanResult{
				Success: true,
				Service: "cassandra",
				Banner:  banner,
			}
		}
		common.LogDebug(fmt.Sprintf("Cassandra服务识别失败: %s", target))
		return &ScanResult{
			Success: false,
			Service: "cassandra",
			Error:   err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("Cassandra服务识别连接成功: %s", target))
	defer session.Close()

	banner := "Cassandra"
	common.LogSuccess(fmt.Sprintf("Cassandra %s %s", target, banner))
	common.LogDebug(fmt.Sprintf("Cassandra服务识别完成(无认证): %s", target))
	return &ScanResult{
		Success: true,
		Service: "cassandra",
		Banner:  banner,
	}
}

// tryNoAuthConnection 尝试无认证连接
func (p *CassandraPlugin) tryNoAuthConnection(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Cassandra连接 %s 受限: %s", target, reason))
		return nil
	}

	// 创建不需要认证的集群配置
	cluster := gocql.NewCluster(info.Host)
	port, _ := strconv.Atoi(info.Ports)
	cluster.Port = port
	cluster.Timeout = time.Duration(common.Timeout) * time.Second
	cluster.ConnectTimeout = time.Duration(common.Timeout) * time.Second
	// 不设置认证器，尝试无认证连接
	
	common.LogDebug(fmt.Sprintf("Cassandra尝试建立无认证连接: %s", target))
	session, err := cluster.CreateSession()
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("Cassandra无认证连接失败: %s, 错误: %v", target, err))
		return nil
	}
	
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("Cassandra无认证连接成功: %s", target))

	// 测试基本查询
	var dummy string
	err = session.Query("SELECT cluster_name FROM system.local").WithContext(ctx).Scan(&dummy)
	if err != nil {
		session.Close()
		common.LogDebug(fmt.Sprintf("Cassandra无认证查询失败: %s, 错误: %v", target, err))
		return nil
	}
	
	session.Close()
	common.LogSuccess(fmt.Sprintf("Cassandra %s 无需认证", target))
	common.LogDebug(fmt.Sprintf("Cassandra无认证访问成功: %s", target))
	return &ScanResult{
		Success: true,
		Service: "cassandra",
		Banner:  fmt.Sprintf("Cassandra (无认证, 集群: %s)", dummy),
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("cassandra", func() Plugin {
		return NewCassandraPlugin()
	}, []int{9042, 9160, 7000, 7001})
}