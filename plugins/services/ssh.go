package services

import (
	"context"
	"fmt"
	"io/ioutil"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
	"golang.org/x/crypto/ssh"
)

// SSHErrorType SSH错误分类
type SSHErrorType int

const (
	SSHErrorAuth    SSHErrorType = iota // 认证错误 - 密码错误，不重试
	SSHErrorNetwork                     // 网络错误 - 连接问题，可重试
	SSHErrorUnknown                     // 未知错误
)

// SSHTestResult SSH测试结果
type SSHTestResult struct {
	Client    *ssh.Client
	ErrorType SSHErrorType
	Error     error
}

// isNetworkError 判断是否为网络错误
func isNetworkError(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())

	// 网络错误关键词
	networkErrors := []string{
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

// isAuthError 判断是否为认证错误
func isAuthError(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())

	// 认证错误关键词
	authErrors := []string{
		"unable to authenticate",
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

// classifySSHError 分类SSH错误
func classifySSHError(err error) SSHErrorType {
	if err == nil {
		return SSHErrorUnknown
	}

	if isAuthError(err) {
		return SSHErrorAuth
	}

	if isNetworkError(err) {
		return SSHErrorNetwork
	}

	return SSHErrorUnknown
}

// SSHPlugin SSH扫描和利用插件 - 单文件实现，包含真正的利用功能
type SSHPlugin struct {
	plugins.BasePlugin
}

// NewSSHPlugin 创建SSH插件
func NewSSHPlugin() *SSHPlugin {
	return &SSHPlugin{
		BasePlugin: plugins.NewBasePlugin("ssh"),
	}
}

// Scan 执行SSH扫描 - 支持密码和密钥认证
func (p *SSHPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 如果指定了SSH密钥，优先使用密钥认证
	if common.SshKeyPath != "" {
		if result := p.scanWithKey(ctx, info); result != nil && result.Success {
			common.LogSuccess(i18n.GetTextF("ssh_key_auth_success", target, result.Username))
			return result
		}
	}

	// 如果禁用暴力破解，只做服务识别
	if common.DisableBrute {
		return p.identifyService(info)
	}

	// 生成测试凭据
	credentials := GenerateCredentials("ssh")
	if len(credentials) == 0 {
		// SSH默认凭据
		credentials = []Credential{
			{Username: "root", Password: ""},
			{Username: "root", Password: "root"},
			{Username: "root", Password: "toor"},
			{Username: "admin", Password: "admin"},
			{Username: "admin", Password: ""},
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// scanWithKey 使用SSH私钥扫描
func (p *SSHPlugin) scanWithKey(ctx context.Context, info *common.HostInfo) *ScanResult {
	// 读取私钥文件
	keyData, err := ioutil.ReadFile(common.SshKeyPath)
	if err != nil {
		common.LogError(i18n.GetTextF("ssh_key_read_failed", err))
		return nil
	}

	// 常见的SSH用户名
	usernames := common.Userdict["ssh"]
	if len(usernames) == 0 {
		usernames = []string{"root", "admin", "ubuntu", "centos", "user", "git", "www-data"}
	}

	// 逐个测试用户名
	for _, username := range usernames {
		cred := Credential{
			Username: username,
			KeyData:  keyData,
		}

		if result := p.testCredential(ctx, info, cred); result.Client != nil {
			_ = result.Client.Close()
			return &ScanResult{
				Success:  true,
				Service:  "ssh",
				Username: username,
			}
		}
	}

	return nil
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *SSHPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 使用ModuleThreadNum控制并发度
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 10 // 默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("SSH并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))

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
				common.LogDebug(fmt.Sprintf("SSH测试凭据: %s %s:%s", target, cred.Username, cred.Password))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("SSH上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "ssh",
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
						// SSH认证成功，关闭连接
						_ = result.Client.Close()

						common.LogDebug(fmt.Sprintf("SSH认证成功: %s %s:%s", target, cred.Username, cred.Password))
						// 记录成功发现弱密码
						common.LogSuccess(i18n.GetTextF("ssh_pwd_auth_success", target, cred.Username, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "ssh",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}

					// 失败了，判断错误类型
					if result.ErrorType == SSHErrorAuth {
						// 认证错误，不重试
						common.LogDebug(fmt.Sprintf("SSH认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
						break
					} else if result.ErrorType == SSHErrorNetwork {
						// 网络错误，可以重试
						if attempt < maxRetries-1 {
							common.LogDebug(fmt.Sprintf("SSH网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, result.Error))

							// 检查Context是否被取消
							select {
							case <-ctx.Done():
								common.LogDebug(fmt.Sprintf("SSH上下文取消，停止重试: %s", target))
								resultChan <- &ScanResult{
									Success: false,
									Service: "ssh",
									Error:   ctx.Err(),
								}
								return
							case <-time.After(retryDelay):
								// 继续下次重试
							}
						} else {
							// 重试次数用完
							common.LogDebug(fmt.Sprintf("SSH网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						}
					} else {
						// 未知错误，不重试
						common.LogDebug(fmt.Sprintf("SSH未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, result.Error))
						break
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("SSH worker完成: %s", target))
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
				Service: "ssh",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("SSH暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "ssh",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

// testCredential 测试单个凭据 - 返回测试结果包含错误分类
func (p *SSHPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) *SSHTestResult {
	// 创建SSH配置
	config := &ssh.ClientConfig{
		User:            cred.Username,
		Timeout:         time.Duration(common.Timeout) * time.Second,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // 忽略主机密钥验证
	}

	// 设置认证方法
	if len(cred.KeyData) > 0 {
		// 私钥认证
		signer, err := ssh.ParsePrivateKey(cred.KeyData)
		if err != nil {
			return &SSHTestResult{
				Client:    nil,
				ErrorType: SSHErrorAuth,
				Error:     err,
			}
		}
		config.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else {
		// 密码认证
		config.Auth = []ssh.AuthMethod{ssh.Password(cred.Password)}
	}

	// 建立连接
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 使用Context控制超时
	type sshResult struct {
		client *ssh.Client
		err    error
	}

	// WrapperTcpWithTimeout内部已包含发包限制检查
	resultChan := make(chan sshResult, 1)
	go func() {
		// 使用统一TCP包装器建立连接
		conn, err := common.WrapperTcpWithTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
		if err != nil {
			resultChan <- sshResult{client: nil, err: err}
			return
		}

		// 在已建立的TCP连接上创建SSH客户端连接
		sshConn, chans, reqs, err := ssh.NewClientConn(conn, target, config)
		if err != nil {
			_ = conn.Close()
			resultChan <- sshResult{client: nil, err: err}
			return
		}

		// 创建SSH客户端
		client := ssh.NewClient(sshConn, chans, reqs)
		resultChan <- sshResult{client: client, err: nil}
	}()

	select {
	case result := <-resultChan:
		if result.err != nil {
			common.LogDebug(fmt.Sprintf("SSH连接失败: %s, 错误: %v", target, result.err))

			// 分类错误类型
			errorType := classifySSHError(result.err)
			return &SSHTestResult{
				Client:    nil,
				ErrorType: errorType,
				Error:     result.err,
			}
		}
		common.LogDebug(fmt.Sprintf("SSH连接成功: %s", target))
		return &SSHTestResult{
			Client:    result.client,
			ErrorType: SSHErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	case <-ctx.Done():
		common.LogDebug(fmt.Sprintf("SSH连接超时: %s", target))
		return &SSHTestResult{
			Client:    nil,
			ErrorType: SSHErrorNetwork,
			Error:     ctx.Err(),
		}
	}
}

// executeCommand 在SSH连接上执行命令
func (p *SSHPlugin) executeCommand(client *ssh.Client, cmd string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()

	output, err := session.CombinedOutput(cmd)
	return string(output), err
}

// identifyService 服务识别 - 不进行暴力破解时的功能
func (p *SSHPlugin) identifyService(info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 使用统一TCP包装器获取SSH Banner
	conn, err := common.SafeTCPDial(target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "ssh",
			Error:   err,
		}
	}
	defer func() { _ = conn.Close() }()

	// 读取SSH Banner
	if banner := p.readSSHBanner(conn); banner != "" {
		common.LogSuccess(i18n.GetTextF("ssh_service_identified", target, banner))
		return &ScanResult{
			Success: true,
			Service: "ssh",
			Banner:  banner,
		}
	}

	return &ScanResult{
		Success: false,
		Service: "ssh",
		Error:   fmt.Errorf("无法识别为SSH服务"),
	}
}

// readSSHBanner 读取SSH服务器Banner
func (p *SSHPlugin) readSSHBanner(conn net.Conn) string {
	// 设置读取超时
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	// 读取Banner
	banner := make([]byte, 256)
	n, err := conn.Read(banner)
	if err != nil || n < 4 {
		return ""
	}

	bannerStr := strings.TrimSpace(string(banner[:n]))

	// 检查SSH协议标识
	if strings.HasPrefix(bannerStr, "SSH-") {
		// 使用正则表达式解析版本信息
		if matched := regexp.MustCompile(`SSH-([0-9.]+)-(.+)`).FindStringSubmatch(bannerStr); len(matched) >= 3 {
			protocolVersion := matched[1]
			serverVersion := matched[2]
			return fmt.Sprintf("SSH %s (%s)", protocolVersion, serverVersion)
		}
		return fmt.Sprintf("SSH服务: %s", bannerStr)
	}

	return ""
}

// init 自动注册插件
func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("ssh", func() Plugin {
		return NewSSHPlugin()
	}, []int{22, 2222, 2200, 22222})
}
