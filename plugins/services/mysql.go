package services

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// MySQLErrorType MySQL错误分类
type MySQLErrorType int

const (
	MySQLErrorAuth    MySQLErrorType = iota // 认证错误 - 密码错误，不重试
	MySQLErrorNetwork                       // 网络错误 - 连接问题，可重试
	MySQLErrorUnknown                       // 未知错误
)

// MySQLTestResult MySQL测试结果
type MySQLTestResult struct {
	Success   bool
	ErrorType MySQLErrorType
	Error     error
}

// isMySQLNetworkError 判断是否为MySQL网络错误
func isMySQLNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// MySQL网络错误关键词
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
		"too many connections",
		"can't connect to mysql server",
		"lost connection to mysql server",
		"mysql server has gone away",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isMySQLAuthError 判断是否为MySQL认证错误
func isMySQLAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// MySQL认证错误关键词
	authErrors := []string{
		"access denied for user",
		"unknown database",
		"host is not allowed",
		"authentication failed",
		"permission denied",
		"invalid credentials",
		"bad password",
		"login incorrect",
		"user does not exist",
		"password does not match",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyMySQLError 分类MySQL错误
func classifyMySQLError(err error) MySQLErrorType {
	if err == nil {
		return MySQLErrorUnknown
	}
	
	if isMySQLAuthError(err) {
		return MySQLErrorAuth
	}
	
	if isMySQLNetworkError(err) {
		return MySQLErrorNetwork
	}
	
	return MySQLErrorUnknown
}

type MySQLPlugin struct {
	plugins.BasePlugin
}

func NewMySQLPlugin() *MySQLPlugin {
	return &MySQLPlugin{
		BasePlugin: plugins.NewBasePlugin("mysql"),
	}
}



func (p *MySQLPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	if common.DisableBrute {
		return p.identifyService(info)
	}

	credentials := GenerateCredentials("mysql")
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "mysql",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *MySQLPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 10  // 默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("MySQL并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("MySQL测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("MySQL上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "mysql", 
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
					
					if result.Success {
						common.LogDebug(fmt.Sprintf("MySQL认证成功: %s %s:%s", target, cred.Username, cred.Password))
						// 记录成功发现弱密码
						common.LogSuccess(fmt.Sprintf("MySQL %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "mysql",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if result.ErrorType == MySQLErrorAuth {
						// 认证错误，不重试
						common.LogDebug(fmt.Sprintf("MySQL认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
						break
					} else if result.ErrorType == MySQLErrorNetwork {
						// 网络错误，可以重试
						if attempt < maxRetries-1 {
							common.LogDebug(fmt.Sprintf("MySQL网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, result.Error))
							
							// 检查Context是否被取消
							select {
							case <-ctx.Done():
								common.LogDebug(fmt.Sprintf("MySQL上下文取消，停止重试: %s", target))
								resultChan <- &ScanResult{
									Success: false,
									Service: "mysql",
									Error:   ctx.Err(),
								}
								return
							case <-time.After(retryDelay):
								// 继续下次重试
							}
						} else {
							// 重试次数用完
							common.LogDebug(fmt.Sprintf("MySQL网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						}
					} else {
						// 未知错误，不重试
						common.LogDebug(fmt.Sprintf("MySQL未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						break
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("MySQL worker完成: %s", target))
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
				Service: "mysql",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("MySQL暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "mysql",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testCredential 测试单个凭据 - 返回测试结果包含错误分类
func (p *MySQLPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *MySQLTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("MySQL连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("MySQL发包限制阻止连接: %s", target))
		return &MySQLTestResult{
			Success:   false,
			ErrorType: MySQLErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}
	
	// 建立MySQL连接
	connStr := fmt.Sprintf("%s:%s@tcp(%s:%s)/mysql?charset=utf8&timeout=%ds",
		cred.Username, cred.Password, info.Host, info.Ports, common.Timeout)
	
	db, err := sql.Open("mysql", connStr)
	if err != nil {
		common.LogDebug(fmt.Sprintf("MySQL连接创建失败: %s, 错误: %v", target, err))
		// 计数失败连接
		common.IncrementTCPFailedPacketCount()
		
		// 分类错误类型
		errorType := classifyMySQLError(err)
		return &MySQLTestResult{
			Success:   false,
			ErrorType: errorType,
			Error:     err,
		}
	}
	defer db.Close()

	db.SetConnMaxLifetime(time.Duration(common.Timeout) * time.Second)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	err = db.PingContext(ctx)
	if err == nil {
		// 计数成功连接
		common.IncrementTCPSuccessPacketCount()
		common.LogDebug(fmt.Sprintf("MySQL连接成功: %s", target))
		return &MySQLTestResult{
			Success:   true,
			ErrorType: MySQLErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	} else {
		// 计数失败连接
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("MySQL ping失败: %s, 错误: %v", target, err))
		
		// 分类错误类型
		errorType := classifyMySQLError(err)
		return &MySQLTestResult{
			Success:   false,
			ErrorType: errorType,
			Error:     err,
		}
	}
}


func (p *MySQLPlugin) identifyService(info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("MySQL服务识别 %s 受限: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "mysql",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	conn, err := common.SafeTCPDial(target, time.Duration(common.Timeout)*time.Second)
	if err == nil {
		// 计数成功连接
		common.IncrementTCPSuccessPacketCount()
	} else {
		// 计数失败连接  
		common.IncrementTCPFailedPacketCount()
	}
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "mysql",
			Error:   err,
		}
	}
	defer conn.Close()

	if banner := p.readMySQLBanner(conn); banner != "" {
		common.LogSuccess(fmt.Sprintf("MySQL %s %s", target, banner))
		return &ScanResult{
			Success: true,
			Service: "mysql",
			Banner:  banner,
		}
	}

	return &ScanResult{
		Success: false,
		Service: "mysql",
		Error:   fmt.Errorf("无法识别为MySQL服务"),
	}
}

func (p *MySQLPlugin) readMySQLBanner(conn net.Conn) string {
	conn.SetReadDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	handshake := make([]byte, 256)
	n, err := conn.Read(handshake)
	if err != nil || n < 10 {
		return ""
	}

	if handshake[4] != 10 {
		return ""
	}

	versionStart := 5
	versionEnd := versionStart
	for versionEnd < n && handshake[versionEnd] != 0 {
		versionEnd++
	}

	if versionEnd <= versionStart {
		return ""
	}

	versionStr := string(handshake[versionStart:versionEnd])
	return fmt.Sprintf("MySQL %s", versionStr)
}


func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("mysql", func() Plugin {
		return NewMySQLPlugin()
	}, []int{3306, 3307, 33060})
}