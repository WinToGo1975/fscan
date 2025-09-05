package services

import (
	"context"
	"fmt"
	"strings"
	"time"

	ftplib "github.com/jlaffaye/ftp"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// FTPErrorType FTP错误分类
type FTPErrorType int

const (
	FTPErrorAuth    FTPErrorType = iota // 认证错误 - 密码错误，不重试
	FTPErrorNetwork                     // 网络错误 - 连接问题，可重试
	FTPErrorUnknown                     // 未知错误
)

// FTPTestResult FTP测试结果
type FTPTestResult struct {
	Client    *ftplib.ServerConn
	ErrorType FTPErrorType
	Error     error
}

// isFTPNetworkError 判断是否为FTP网络错误
func isFTPNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// FTP网络错误关键词
	networkErrors := []string{
		"421 there are too many connections",
		"connection reset by peer",
		"connection refused",
		"timeout",
		"network unreachable",
		"broken pipe",
		"no route to host",
		"connection timed out",
		"i/o timeout",
		"connection aborted",
		"host is down",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isFTPAuthError 判断是否为FTP认证错误
func isFTPAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// FTP认证错误关键词
	authErrors := []string{
		"530 login incorrect",
		"530 not logged in",
		"530 user cannot log in",
		"530 authentication failed",
		"authentication failed",
		"permission denied",
		"access denied",
		"invalid credentials",
		"bad password",
		"login incorrect",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyFTPError 分类FTP错误
func classifyFTPError(err error) FTPErrorType {
	if err == nil {
		return FTPErrorUnknown
	}
	
	if isFTPAuthError(err) {
		return FTPErrorAuth
	}
	
	if isFTPNetworkError(err) {
		return FTPErrorNetwork
	}
	
	return FTPErrorUnknown
}

type FTPPlugin struct {
	plugins.BasePlugin
}

func NewFTPPlugin() *FTPPlugin {
	return &FTPPlugin{
		BasePlugin: plugins.NewBasePlugin("ftp"),
	}
}



func (p *FTPPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	if common.DisableBrute {
		return p.identifyService(info)
	}

	credentials := GenerateCredentials("ftp")
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: "ftp",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


// testCredential 测试单个凭据 - 返回测试结果包含错误分类
func (p *FTPPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *FTPTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("FTP连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("FTP发包限制阻止连接: %s", target))
		return &FTPTestResult{
			Client:    nil,
			ErrorType: FTPErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	conn, err := ftplib.DialTimeout(target, timeout)
	if err == nil {
		// 计数成功连接
		common.IncrementTCPSuccessPacketCount()
		common.LogDebug(fmt.Sprintf("FTP连接成功: %s", target))
	} else {
		// 计数失败连接  
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("FTP连接失败: %s, 错误: %v", target, err))
		
		// 分类错误类型
		errorType := classifyFTPError(err)
		return &FTPTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	err = conn.Login(cred.Username, cred.Password)
	if err != nil {
		common.LogDebug(fmt.Sprintf("FTP登录失败: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, err))
		conn.Quit()
		
		// 分类错误类型
		errorType := classifyFTPError(err)
		return &FTPTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	
	common.LogDebug(fmt.Sprintf("FTP登录成功: %s %s:%s", target, cred.Username, cred.Password))

	return &FTPTestResult{
		Client:    conn,
		ErrorType: FTPErrorUnknown, // 成功时错误类型无意义
		Error:     nil,
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *FTPPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 10  // 默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("FTP并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("FTP测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("FTP上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "ftp", 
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
					
					if result.Client != nil {
						// FTP认证成功，关闭连接
						result.Client.Quit()
						
						common.LogDebug(fmt.Sprintf("FTP认证成功: %s %s:%s", target, cred.Username, cred.Password))
						// 记录成功发现弱密码
						common.LogSuccess(fmt.Sprintf("FTP %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "ftp",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if result.ErrorType == FTPErrorAuth {
						// 认证错误，不重试
						common.LogDebug(fmt.Sprintf("FTP认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
						break
					} else if result.ErrorType == FTPErrorNetwork {
						// 网络错误，可以重试
						if attempt < maxRetries-1 {
							common.LogDebug(fmt.Sprintf("FTP网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, result.Error))
							
							// 检查Context是否被取消
							select {
							case <-ctx.Done():
								common.LogDebug(fmt.Sprintf("FTP上下文取消，停止重试: %s", target))
								resultChan <- &ScanResult{
									Success: false,
									Service: "ftp",
									Error:   ctx.Err(),
								}
								return
							case <-time.After(retryDelay):
								// 继续下次重试
							}
						} else {
							// 重试次数用完
							common.LogDebug(fmt.Sprintf("FTP网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						}
					} else {
						// 未知错误，不重试
						common.LogDebug(fmt.Sprintf("FTP未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						break
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("FTP worker完成: %s", target))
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
				Service: "ftp",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("FTP暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "ftp",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *FTPPlugin) identifyService(info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("FTP服务识别 %s 受限: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "ftp",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	conn, err := ftplib.DialTimeout(target, timeout)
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
			Service: "ftp",
			Error:   err,
		}
	}
	defer conn.Quit()

	banner := "FTP"
	common.LogSuccess(fmt.Sprintf("FTP %s %s", target, banner))
	return &ScanResult{
		Success: true,
		Service: "ftp",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("ftp", func() Plugin {
		return NewFTPPlugin()
	}, []int{21, 2121, 990})
}