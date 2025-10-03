package services

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// RsyncErrorType Rsync错误分类
type RsyncErrorType int

const (
	RsyncErrorAuth    RsyncErrorType = iota // 认证错误 - 密码错误，不重试
	RsyncErrorNetwork                       // 网络错误 - 连接问题，可重试
	RsyncErrorUnknown                       // 未知错误
)

// RsyncTestResult Rsync测试结果
type RsyncTestResult struct {
	Success   bool
	Modules   []string
	ErrorType RsyncErrorType
	Error     error
}

// isRsyncNetworkError 判断是否为Rsync网络错误
func isRsyncNetworkError(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())

	// Rsync网络错误关键词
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
		"protocol error",
		"unexpected eof",
		"connection abort",
		"network down",
	}

	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}

	return false
}

// isRsyncAuthError 判断是否为Rsync认证错误
func isRsyncAuthError(err error, response string) bool {
	if err == nil && response == "" {
		return false
	}

	// 检查错误信息
	if err != nil {
		errStr := strings.ToLower(err.Error())

		// Rsync认证错误关键词
		authErrors := []string{
			"authentication failed",
			"access denied",
			"permission denied",
			"unauthorized",
			"invalid credentials",
			"wrong password",
			"bad password",
			"login incorrect",
			"auth failed",
			"authentication error",
			"invalid user",
			"user not found",
			"password incorrect",
			"credential",
		}

		for _, keyword := range authErrors {
			if strings.Contains(errStr, keyword) {
				return true
			}
		}
	}

	// 检查Rsync协议响应
	if response != "" {
		responseStr := strings.ToLower(response)

		// Rsync协议认证失败响应
		authResponses := []string{
			"@error: auth failed",
			"@error: access denied",
			"@error: permission denied",
			"@error: unauthorized",
			"@error: invalid user",
			"@error: authentication failed",
			"@error: bad password",
			"@error: wrong password",
			"password required",
			"authentication required",
		}

		for _, keyword := range authResponses {
			if strings.Contains(responseStr, keyword) {
				return true
			}
		}
	}

	return false
}

// classifyRsyncError 分类Rsync错误
func classifyRsyncError(err error, response string) RsyncErrorType {
	if err == nil && response == "" {
		return RsyncErrorUnknown
	}

	if isRsyncAuthError(err, response) {
		return RsyncErrorAuth
	}

	if isRsyncNetworkError(err) {
		return RsyncErrorNetwork
	}

	return RsyncErrorUnknown
}

type RsyncPlugin struct {
	plugins.BasePlugin
}

func NewRsyncPlugin() *RsyncPlugin {
	return &RsyncPlugin{
		BasePlugin: plugins.NewBasePlugin("rsync"),
	}
}

func (p *RsyncPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("Rsync暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	// 首先检测未授权访问
	common.LogDebug(fmt.Sprintf("Rsync开始检查未授权访问: %s", target))
	if result := p.testUnauthorizedAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("Rsync %s %s", target, result.Banner))
		return result
	}

	// 生成密码字典并开始暴力破解
	common.LogDebug(fmt.Sprintf("Rsync开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("rsync")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("Rsync没有可用的测试凭据: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "rsync",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("Rsync开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *RsyncPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 使用ModuleThreadNum控制并发度，Rsync默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20 // Rsync默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("Rsync并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))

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
				common.LogDebug(fmt.Sprintf("Rsync测试凭据: %s %s:%s", target, cred.Username, cred.Password))

				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Rsync上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "rsync",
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
						// Rsync认证成功
						common.LogDebug(fmt.Sprintf("Rsync认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("Rsync %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "rsync",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}

					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == RsyncErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("Rsync认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == RsyncErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("Rsync网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))

								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("Rsync上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "rsync",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("Rsync网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("Rsync未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Rsync worker完成: %s", target))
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
				Service: "rsync",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("Rsync暴力破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "rsync",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *RsyncPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("Rsync开始未授权访问检测: %s", target))
	// connectToRsync内部调用WrapperTcpWithTimeout，已包含发包限制检查
	conn := p.connectToRsync(ctx, info)
	if conn == nil {
		common.LogDebug(fmt.Sprintf("Rsync未授权检测连接失败: %s", target))
		return nil
	}
	defer func() { _ = conn.Close() }()

	common.LogDebug(fmt.Sprintf("Rsync连接成功，开始获取模块列表: %s", target))
	modules := p.getModules(conn)
	common.LogDebug(fmt.Sprintf("Rsync获取模块列表结果: %s, 模块数量: %d", target, len(modules)))

	if len(modules) > 0 {
		common.LogDebug(fmt.Sprintf("Rsync检测到未授权访问: %s, 可用模块: %v", target, modules))
		banner := fmt.Sprintf("未授权访问 - 可用模块: %s", strings.Join(modules, ", "))
		return &plugins.Result{
			Success: true,
			Service: "rsync",
			Banner:  banner,
		}
	}

	common.LogDebug(fmt.Sprintf("Rsync未检测到未授权访问: %s", target))
	return nil
}

func (p *RsyncPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) bool {
	testResult := p.testCredentialWithResult(ctx, info, cred)
	return testResult != nil && testResult.Success
}

// testCredentialWithResult 测试Rsync凭据，返回详细结果用于并发处理
func (p *RsyncPlugin) testCredentialWithResult(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *RsyncTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("Rsync开始连接测试: %s %s:%s", target, cred.Username, cred.Password))
	// connectToRsync内部调用WrapperTcpWithTimeout，已包含发包限制检查
	conn := p.connectToRsync(ctx, info)
	if conn == nil {
		common.LogDebug(fmt.Sprintf("Rsync连接失败: %s %s:%s", target, cred.Username, cred.Password))
		return &RsyncTestResult{
			Success:   false,
			Modules:   nil,
			ErrorType: RsyncErrorNetwork,
			Error:     fmt.Errorf("无法连接到Rsync服务"),
		}
	}
	defer func() { _ = conn.Close() }()

	common.LogDebug(fmt.Sprintf("Rsync连接成功，开始认证测试: %s %s:%s", target, cred.Username, cred.Password))

	// 先获取可用模块列表
	modules := p.getModules(conn)
	if len(modules) == 0 {
		common.LogDebug(fmt.Sprintf("Rsync未获取到模块列表: %s", target))
		return &RsyncTestResult{
			Success:   false,
			Modules:   nil,
			ErrorType: RsyncErrorUnknown,
			Error:     fmt.Errorf("无法获取模块列表"),
		}
	}

	// 尝试使用凭据访问第一个模块进行认证测试
	firstModule := modules[0]
	common.LogDebug(fmt.Sprintf("Rsync尝试认证访问模块: %s, 模块: %s, 凭据: %s:%s", target, firstModule, cred.Username, cred.Password))

	success := p.testModuleAccess(conn, firstModule, cred, info)
	if success {
		common.LogDebug(fmt.Sprintf("Rsync认证成功: %s %s:%s", target, cred.Username, cred.Password))
		return &RsyncTestResult{
			Success:   true,
			Modules:   modules,
			ErrorType: RsyncErrorUnknown,
			Error:     nil,
		}
	} else {
		common.LogDebug(fmt.Sprintf("Rsync认证失败: %s %s:%s", target, cred.Username, cred.Password))
		return &RsyncTestResult{
			Success:   false,
			Modules:   nil,
			ErrorType: RsyncErrorAuth,
			Error:     fmt.Errorf("认证失败"),
		}
	}
}

func (p *RsyncPlugin) connectToRsync(ctx context.Context, info *common.HostInfo) net.Conn {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	timeout := time.Duration(common.Timeout) * time.Second
	common.LogDebug(fmt.Sprintf("Rsync开始建立TCP连接: %s, 超时: %v", target, timeout))

	// WrapperTcpWithTimeout内部已包含发包限制检查
	conn, err := common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		common.LogDebug(fmt.Sprintf("RsyncTCP连接失败: %s, 错误: %v", target, err))
		return nil
	}
	common.LogDebug(fmt.Sprintf("RsyncTCP连接成功: %s", target))

	_ = conn.SetDeadline(time.Now().Add(timeout))
	common.LogDebug(fmt.Sprintf("Rsync连接超时设置成功: %s, 超时: %v", target, timeout))
	return conn
}

func (p *RsyncPlugin) getModules(conn net.Conn) []string {
	timeout := time.Duration(common.Timeout) * time.Second

	common.LogDebug(fmt.Sprintf("Rsync开始发送模块列表请求"))
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("\n")); err != nil {
		common.LogDebug(fmt.Sprintf("Rsync发送模块列表请求失败: %v", err))
		return nil
	}
	common.LogDebug(fmt.Sprintf("Rsync模块列表请求发送成功"))

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	scanner := bufio.NewScanner(conn)
	common.LogDebug(fmt.Sprintf("Rsync开始读取模块列表响应"))

	var modules []string
	lineCount := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		lineCount++
		common.LogDebug(fmt.Sprintf("Rsync读取响应行 %d: %s", lineCount, line))

		if line == "" {
			common.LogDebug(fmt.Sprintf("Rsync跳过空行"))
			continue
		}

		if strings.HasPrefix(line, "@RSYNCD: EXIT") {
			common.LogDebug(fmt.Sprintf("Rsync检测到退出标记，结束读取"))
			break
		}

		if strings.HasPrefix(line, "@RSYNCD:") {
			common.LogDebug(fmt.Sprintf("Rsync跳过协议标记行: %s", line))
			continue
		}

		common.LogDebug(fmt.Sprintf("Rsync检测到模块: %s", line))
		modules = append(modules, line)
	}

	if err := scanner.Err(); err != nil {
		common.LogDebug(fmt.Sprintf("Rsync读取响应错误: %v", err))
	}

	common.LogDebug(fmt.Sprintf("Rsync模块列表读取完成，共读取%d行，%d个模块", lineCount, len(modules)))
	return modules
}

func (p *RsyncPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("Rsync开始服务识别: %s", target))

	common.LogDebug(fmt.Sprintf("Rsync开始连接服务: %s", target))
	// connectToRsync内部调用WrapperTcpWithTimeout，已包含发包限制检查
	conn := p.connectToRsync(ctx, info)
	if conn == nil {
		common.LogDebug(fmt.Sprintf("Rsync服务连接失败: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "rsync",
			Error:   fmt.Errorf("无法连接到Rsync服务"),
		}
	}
	defer func() { _ = conn.Close() }()

	common.LogDebug(fmt.Sprintf("Rsync连接成功，开始协议检测: %s", target))
	timeout := time.Duration(common.Timeout) * time.Second

	common.LogDebug(fmt.Sprintf("Rsync发送协议探测请求: %s", target))
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("\n")); err != nil {
		common.LogDebug(fmt.Sprintf("Rsync发送协议探测请求失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rsync",
			Error:   err,
		}
	}

	common.LogDebug(fmt.Sprintf("Rsync开始读取协议响应: %s", target))
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 1024)
	n, err := conn.Read(response)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Rsync读取协议响应失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "rsync",
			Error:   err,
		}
	}

	responseStr := string(response[:n])
	common.LogDebug(fmt.Sprintf("Rsync协议响应長度: %s, %d 字节", target, n))
	common.LogDebug(fmt.Sprintf("Rsync协议响应内容: %s, %q", target, responseStr))

	var banner string

	if strings.Contains(responseStr, "@RSYNCD") {
		common.LogDebug(fmt.Sprintf("Rsync检测到RSYNCD协议标记: %s", target))
		lines := strings.Split(responseStr, "\n")
		for i, line := range lines {
			common.LogDebug(fmt.Sprintf("Rsync分析响应行 %d: %s, %q", i, target, line))
			if strings.HasPrefix(line, "@RSYNCD:") {
				banner = fmt.Sprintf("Rsync服务 (%s)", strings.TrimSpace(line))
				common.LogDebug(fmt.Sprintf("Rsync协议版本检测: %s, 版本: %s", target, line))
				break
			}
		}
		if banner == "" {
			banner = "Rsync文件同步服务"
			common.LogDebug(fmt.Sprintf("Rsync使用默认banner: %s", target))
		}
	} else {
		common.LogDebug(fmt.Sprintf("Rsync未检测到RSYNCD协议标记，识别失败: %s", target))
		return &plugins.Result{
			Success: false,
			Service: "rsync",
			Error:   fmt.Errorf("无法识别为Rsync服务"),
		}
	}

	common.LogDebug(fmt.Sprintf("Rsync服务识别成功: %s, banner: %s", target, banner))
	common.LogSuccess(fmt.Sprintf("Rsync %s %s", target, banner))

	return &plugins.Result{
		Success: true,
		Service: "rsync",
		Banner:  banner,
	}
}

// testModuleAccess 测试使用凭据访问Rsync模块
func (p *RsyncPlugin) testModuleAccess(conn net.Conn, module string, cred plugins.Credential, info *common.HostInfo) bool {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	common.LogDebug(fmt.Sprintf("Rsync开始测试模块访问: %s, 模块: %s, 用户: %s", target, module, cred.Username))

	// 发送模块访问请求
	moduleRequest := fmt.Sprintf("%s\n", module)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(moduleRequest)); err != nil {
		common.LogDebug(fmt.Sprintf("Rsync发送模块请求失败: %s, 错误: %v", target, err))
		return false
	}

	// 读取服务器响应
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 4096)
	n, err := conn.Read(response)
	if err != nil {
		common.LogDebug(fmt.Sprintf("Rsync读取模块响应失败: %s, 错误: %v", target, err))
		return false
	}

	responseStr := string(response[:n])
	common.LogDebug(fmt.Sprintf("Rsync模块访问响应: %s, 响应: %s", target, responseStr))

	// 检查是否需要认证
	if strings.Contains(responseStr, "@RSYNCD: AUTHREQD") || strings.Contains(responseStr, "auth required") {
		common.LogDebug(fmt.Sprintf("Rsync模块需要认证: %s, 开始发送凭据", target))

		// 发送用户名
		userRequest := fmt.Sprintf("%s\n", cred.Username)
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte(userRequest)); err != nil {
			common.LogDebug(fmt.Sprintf("Rsync发送用户名失败: %s, 错误: %v", target, err))
			return false
		}

		// 发送密码
		passRequest := fmt.Sprintf("%s\n", cred.Password)
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte(passRequest)); err != nil {
			common.LogDebug(fmt.Sprintf("Rsync发送密码失败: %s, 错误: %v", target, err))
			return false
		}

		// 读取认证结果
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(response)
		if err != nil {
			common.LogDebug(fmt.Sprintf("Rsync读取认证响应失败: %s, 错误: %v", target, err))
			return false
		}

		authResponse := string(response[:n])
		common.LogDebug(fmt.Sprintf("Rsync认证响应: %s, 响应: %s", target, authResponse))

		// 检查认证是否成功
		if strings.Contains(authResponse, "@RSYNCD: OK") {
			common.LogDebug(fmt.Sprintf("Rsync认证成功: %s", target))
			return true
		} else if isRsyncAuthError(nil, authResponse) {
			common.LogDebug(fmt.Sprintf("Rsync认证失败: %s", target))
			return false
		} else if strings.Contains(authResponse, "@ERROR") {
			common.LogDebug(fmt.Sprintf("Rsync服务器报错: %s, 错误: %s", target, authResponse))
			return false
		}

		// 如果没有明确的错误信息，可能是认证成功
		common.LogDebug(fmt.Sprintf("Rsync认证结果不明确，假设成功: %s", target))
		return true
	} else if strings.Contains(responseStr, "@RSYNCD: OK") || strings.Contains(responseStr, "@RSYNCD") {
		// 无需认证，或者已经获得访问权限
		common.LogDebug(fmt.Sprintf("Rsync模块无需认证或认证成功: %s", target))
		return true
	} else if isRsyncAuthError(nil, responseStr) {
		// 明确的认证错误
		common.LogDebug(fmt.Sprintf("Rsync模块访问被拒绝: %s", target))
		return false
	}

	// 默认情况，认为访问失败
	common.LogDebug(fmt.Sprintf("Rsync模块访问结果未知，假设失败: %s", target))
	return false
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	plugins.RegisterWithPorts("rsync", func() plugins.Plugin {
		return NewRsyncPlugin()
	}, []int{873})
}
