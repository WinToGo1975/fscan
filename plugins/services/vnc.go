package services

import (
	"context"
	"crypto/des"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// VNCErrorType VNC错误分类
type VNCErrorType int

const (
	VNCErrorAuth    VNCErrorType = iota // 认证错误 - 密码错误，不重试
	VNCErrorNetwork                     // 网络错误 - 连接问题，可重试
	VNCErrorUnknown                     // 未知错误
)

// VNCTestResult VNC测试结果
type VNCTestResult struct {
	Success   bool
	ErrorType VNCErrorType
	Error     error
}

// isVNCNetworkError 判断是否为VNC网络错误
func isVNCNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// VNC/RFB网络错误关键词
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
		"vnc: server closed connection",
		"vnc: connection has been closed",
		"read tcp",
		"write tcp",
		"use of closed network connection",
		"rfb: connection closed",
		"rfb: server error",
		"protocol error",
		"handshake failed",
		"unexpected end of stream",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isVNCAuthError 判断是否为VNC认证错误
func isVNCAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// VNC认证错误关键词
	authErrors := []string{
		"authentication failed",
		"authentication failure",
		"auth failed",
		"login failed",
		"invalid credentials",
		"invalid password",
		"password incorrect",
		"access denied",
		"permission denied",
		"unauthorized",
		"not authorized",
		"authentication required",
		"vnc authentication failed",
		"rfb authentication failed",
		"invalid vnc password",
		"vnc password incorrect",
		"bad password",
		"wrong password",
		"security handshake failed",
		"authentication type not supported",
		"no suitable authentication scheme",
		"vnc: authentication failure",
		"rfb: authentication failure",
		"security result failed",
		"auth challenge failed",
		"challenge response failed",
		"vnc auth error",
		"rfb auth error",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyVNCError 分类VNC错误
func classifyVNCError(err error) VNCErrorType {
	if err == nil {
		return VNCErrorUnknown
	}
	
	if isVNCAuthError(err) {
		return VNCErrorAuth
	}
	
	if isVNCNetworkError(err) {
		return VNCErrorNetwork
	}
	
	return VNCErrorUnknown
}

type VNCPlugin struct {
	plugins.BasePlugin
}

func NewVNCPlugin() *VNCPlugin {
	return &VNCPlugin{
		BasePlugin: plugins.NewBasePlugin("vnc"),
	}
}



func (p *VNCPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("VNC扫描开始: %s", target))

	if common.DisableBrute {
		common.LogDebug(fmt.Sprintf("VNC暴力破解已禁用，仅进行服务识别: %s", target))
		return p.identifyService(ctx, info)
	}

	// 首先检测未授权访问（最重要的安全检查）
	common.LogDebug(fmt.Sprintf("VNC开始检查未授权访问: %s", target))
	if result := p.testUnauthAccess(ctx, info); result != nil && result.Success {
		common.LogSuccess(fmt.Sprintf("VNC %s %s", target, result.Banner))
		return result
	}

	// 生成密码字典并开始暴力破解
	common.LogDebug(fmt.Sprintf("VNC开始生成凭据: %s", target))
	credentials := GenerateCredentials("vnc")
	if len(credentials) == 0 {
		common.LogDebug(fmt.Sprintf("VNC没有可用的测试凭据: %s", target))
		return &ScanResult{
			Success: false,
			Service: "vnc",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("VNC开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


func (p *VNCPlugin) testUnauthAccess(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("VNC开始未授权访问检测: %s", target))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("VNC未授权检测受限: %s, 原因: %s", target, reason))
		common.LogError(fmt.Sprintf("VNC未授权检测 %s 受限: %s", target, reason))
		return nil
	}
	
	common.LogDebug(fmt.Sprintf("VNC尝试连接: %s", target))
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("VNC连接失败: %s, 错误: %v", target, err))
		return nil
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()
	
	common.LogDebug(fmt.Sprintf("VNC连接成功: %s", target))
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	common.LogDebug(fmt.Sprintf("VNC开始握手协商: %s", target))
	version, err := p.performHandshake(conn)
	if err != nil {
		common.LogDebug(fmt.Sprintf("VNC握手失败: %s, 错误: %v", target, err))
		return nil
	}
	common.LogDebug(fmt.Sprintf("VNC握手成功: %s, 版本: %s", target, version))

	common.LogDebug(fmt.Sprintf("VNC读取安全类型: %s", target))
	authTypes, err := p.readAuthTypes(conn)
	if err != nil {
		common.LogDebug(fmt.Sprintf("VNC读取安全类型失败: %s, 错误: %v", target, err))
		return nil
	}
	common.LogDebug(fmt.Sprintf("VNC安全类型: %s, 支持的类型: %v", target, authTypes))

	// 分析支持的认证类型
	var hasNoAuth, hasVNCAuth bool
	var authTypeNames []string
	
	for _, authType := range authTypes {
		switch authType {
		case 1:
			hasNoAuth = true
			authTypeNames = append(authTypeNames, "None(1)")
		case 2:
			hasVNCAuth = true
			authTypeNames = append(authTypeNames, "VNC Authentication(2)")
		default:
			authTypeNames = append(authTypeNames, fmt.Sprintf("Unknown(%d)", authType))
		}
	}
	
	common.LogDebug(fmt.Sprintf("VNC认证类型分析: %s, 类型: %s", target, strings.Join(authTypeNames, ", ")))
	
	// 检查无认证访问(最严重的漏洞)
	if hasNoAuth {
		common.LogDebug(fmt.Sprintf("VNC发现未授权访问: %s (支持None认证)", target))
		banner := fmt.Sprintf("未授权访问 (RFB %s) - 支持认证类型: %s", version, strings.Join(authTypeNames, ", "))
		return &ScanResult{
			Success: true,
			Service: "vnc",
			Banner:  banner,
		}
	}
	
	// 检查空密码认证绕过
	if hasVNCAuth {
		common.LogDebug(fmt.Sprintf("VNC测试空密码认证绕过: %s", target))
		if p.testEmptyPassword(conn) {
			common.LogDebug(fmt.Sprintf("VNC空密码认证成功: %s", target))
			banner := fmt.Sprintf("空密码访问 (RFB %s) - 支持认证类型: %s", version, strings.Join(authTypeNames, ", "))
			return &ScanResult{
				Success: true,
				Service: "vnc",
				Banner:  banner,
			}
		}
		common.LogDebug(fmt.Sprintf("VNC空密码认证失败: %s", target))
	}

	common.LogDebug(fmt.Sprintf("VNC未授权访问检测完成，未发现漏洞: %s", target))
	return nil
}

// testEmptyPassword 测试空密码认证
func (p *VNCPlugin) testEmptyPassword(conn net.Conn) bool {
	// 选择VNC认证类型
	if _, err := conn.Write([]byte{2}); err != nil {
		return false
	}

	// 读取Challenge
	challenge := make([]byte, 16)
	if _, err := conn.Read(challenge); err != nil {
		return false
	}

	// 使用空密码
	key := make([]byte, 8)
	
	response, err := p.encryptChallenge(challenge, key)
	if err != nil {
		return false
	}

	// 发送认证响应
	if _, err := conn.Write(response); err != nil {
		return false
	}

	// 读取认证结果
	result := make([]byte, 4)
	if _, err := conn.Read(result); err != nil {
		return false
	}

	// 认证成功返回0
	return binary.BigEndian.Uint32(result) == 0
}


func (p *VNCPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) bool {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("VNC认证测试 %s 受限: %s", target, reason))
		return false
	}
	
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		return false
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	_, err = p.performHandshake(conn)
	if err != nil {
		return false
	}

	authTypes, err := p.readAuthTypes(conn)
	if err != nil {
		return false
	}

	var hasVNCAuth bool
	for _, authType := range authTypes {
		if authType == 2 {
			hasVNCAuth = true
			break
		}
	}

	if !hasVNCAuth {
		return false
	}

	if _, err := conn.Write([]byte{2}); err != nil {
		return false
	}

	challenge := make([]byte, 16)
	if _, err := conn.Read(challenge); err != nil {
		return false
	}

	key := make([]byte, 8)
	copy(key, []byte(cred.Password))

	response, err := p.encryptChallenge(challenge, key)
	if err != nil {
		return false
	}

	if _, err := conn.Write(response); err != nil {
		return false
	}

	result := make([]byte, 4)
	if _, err := conn.Read(result); err != nil {
		return false
	}

	return binary.BigEndian.Uint32(result) == 0
}

// testCredentialWithResult 测试VNC凭据并返回详细结果(支持错误分类)
func (p *VNCPlugin) testCredentialWithResult(ctx context.Context, info *common.HostInfo, cred Credential) *VNCTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	common.LogDebug(fmt.Sprintf("VNC开始测试凭据: %s 密码: %s", target, cred.Password))
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		err := fmt.Errorf("发包受限: %s", reason)
		common.LogDebug(fmt.Sprintf("VNC认证测试受限: %s, 原因: %s", target, reason))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     err,
		}
	}
	
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("VNC连接失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()
	
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))
	
	common.LogDebug(fmt.Sprintf("VNC开始握手: %s", target))
	version, err := p.performHandshake(conn)
	if err != nil {
		common.LogDebug(fmt.Sprintf("VNC握手失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     fmt.Errorf("握手失败: %v", err),
		}
	}
	common.LogDebug(fmt.Sprintf("VNC握手成功: %s, 版本: %s", target, version))
	
	common.LogDebug(fmt.Sprintf("VNC读取认证类型: %s", target))
	authTypes, err := p.readAuthTypes(conn)
	if err != nil {
		common.LogDebug(fmt.Sprintf("VNC读取认证类型失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     fmt.Errorf("读取认证类型失败: %v", err),
		}
	}
	common.LogDebug(fmt.Sprintf("VNC认证类型: %s, 支持的类型: %v", target, authTypes))
	
	// 检查是否支持VNC认证(类型2)
	var hasVNCAuth bool
	for _, authType := range authTypes {
		if authType == 2 {
			hasVNCAuth = true
			break
		}
	}
	
	if !hasVNCAuth {
		err := fmt.Errorf("不支持VNC密码认证")
		common.LogDebug(fmt.Sprintf("VNC不支持密码认证: %s", target))
		return &VNCTestResult{
			Success:   false,
			ErrorType: VNCErrorAuth,
			Error:     err,
		}
	}
	
	// 选择VNC认证类型
	common.LogDebug(fmt.Sprintf("VNC选择认证类型: %s", target))
	if _, err := conn.Write([]byte{2}); err != nil {
		common.LogDebug(fmt.Sprintf("VNC选择认证类型失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     fmt.Errorf("选择认证类型失败: %v", err),
		}
	}
	
	// 读取Challenge
	common.LogDebug(fmt.Sprintf("VNC读取Challenge: %s", target))
	challenge := make([]byte, 16)
	if _, err := conn.Read(challenge); err != nil {
		common.LogDebug(fmt.Sprintf("VNC读取Challenge失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     fmt.Errorf("读取Challenge失败: %v", err),
		}
	}
	common.LogDebug(fmt.Sprintf("VNC Challenge读取成功: %s", target))
	
	// 准备密钥
	key := make([]byte, 8)
	copy(key, []byte(cred.Password))
	
	// 加密Challenge
	common.LogDebug(fmt.Sprintf("VNC加密Challenge: %s", target))
	response, err := p.encryptChallenge(challenge, key)
	if err != nil {
		common.LogDebug(fmt.Sprintf("VNC加密Challenge失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: VNCErrorUnknown,
			Error:     fmt.Errorf("加密Challenge失败: %v", err),
		}
	}
	
	// 发送认证响应
	common.LogDebug(fmt.Sprintf("VNC发送认证响应: %s", target))
	if _, err := conn.Write(response); err != nil {
		common.LogDebug(fmt.Sprintf("VNC发送认证响应失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     fmt.Errorf("发送认证响应失败: %v", err),
		}
	}
	
	// 读取认证结果
	common.LogDebug(fmt.Sprintf("VNC读取认证结果: %s", target))
	result := make([]byte, 4)
	if _, err := conn.Read(result); err != nil {
		common.LogDebug(fmt.Sprintf("VNC读取认证结果失败: %s, 错误: %v", target, err))
		return &VNCTestResult{
			Success:   false,
			ErrorType: classifyVNCError(err),
			Error:     fmt.Errorf("读取认证结果失败: %v", err),
		}
	}
	
	authResult := binary.BigEndian.Uint32(result)
	if authResult == 0 {
		// 认证成功
		common.LogDebug(fmt.Sprintf("VNC认证成功: %s 密码: %s", target, cred.Password))
		return &VNCTestResult{
			Success:   true,
			ErrorType: VNCErrorUnknown,
			Error:     nil,
		}
	} else {
		// 认证失败
		err := fmt.Errorf("VNC认证失败，密码错误")
		common.LogDebug(fmt.Sprintf("VNC认证失败: %s 密码: %s, 结果码: %d", target, cred.Password, authResult))
		return &VNCTestResult{
			Success:   false,
			ErrorType: VNCErrorAuth,
			Error:     err,
		}
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *VNCPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []Credential) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，VNC默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // VNC默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("VNC并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("VNC测试凭据: %s 密码: %s", target, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("VNC上下文取消: %s", target))
					resultChan <- &ScanResult{
						Success: false,
						Service: "vnc", 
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
						// VNC认证成功
						common.LogDebug(fmt.Sprintf("VNC认证成功: %s 密码: %s", target, cred.Password))
						common.LogSuccess(fmt.Sprintf("VNC %s %s", target, cred.Password))

						resultChan <- &ScanResult{
							Success:  true,
							Service:  "vnc",
							Username: "",
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == VNCErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("VNC认证失败(密码错误): %s 密码: %s", target, cred.Password))
							break
						} else if testResult.ErrorType == VNCErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("VNC网络错误(重试 %d/%d): %s 密码: %s, 错误: %v", attempt+1, maxRetries, target, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("VNC上下文取消，停止重试: %s", target))
									resultChan <- &ScanResult{
										Success: false,
										Service: "vnc",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("VNC网络错误(重试失败): %s 密码: %s, 错误: %v", target, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("VNC未知错误: %s 密码: %s, 错误: %v", target, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("VNC worker完成: %s", target))
			resultChan <- nil
		}()
	}

	// 收集结果
	successCount := 0
	for i := 0; i < concurrency; i++ {
		select {
		case result := <-resultChan:
			if result != nil && result.Success {
				common.LogDebug(fmt.Sprintf("VNC并发暴力破解成功: %s", target))
				return result
			}
			if result != nil && !result.Success && result.Error != nil {
				successCount++
			}
		case <-ctx.Done():
			common.LogDebug(fmt.Sprintf("VNC并发暴力破解被取消: %s", target))
			return &ScanResult{
				Success: false,
				Service: "vnc",
				Error:   ctx.Err(),
			}
		case <-time.After(time.Duration(common.Timeout*2) * time.Second):
			common.LogDebug(fmt.Sprintf("VNC并发暴力破解超时: %s", target))
			return &ScanResult{
				Success: false,
				Service: "vnc",
				Error:   fmt.Errorf("并发测试超时"),
			}
		}
	}

	common.LogDebug(fmt.Sprintf("VNC并发暴力破解完成，未发现弱密码: %s", target))
	return &ScanResult{
		Success: false,
		Service: "vnc",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}


func (p *VNCPlugin) performHandshake(conn net.Conn) (string, error) {
	versionBuf := make([]byte, 12)
	if _, err := conn.Read(versionBuf); err != nil {
		return "", err
	}

	version := strings.TrimSpace(string(versionBuf))
	
	if _, err := conn.Write(versionBuf); err != nil {
		return "", err
	}

	return version, nil
}

func (p *VNCPlugin) readAuthTypes(conn net.Conn) ([]byte, error) {
	countBuf := make([]byte, 1)
	if _, err := conn.Read(countBuf); err != nil {
		return nil, err
	}

	count := countBuf[0]
	if count == 0 {
		return nil, fmt.Errorf("无可用认证类型")
	}

	authTypes := make([]byte, count)
	if _, err := conn.Read(authTypes); err != nil {
		return nil, err
	}

	return authTypes, nil
}

func (p *VNCPlugin) encryptChallenge(challenge, key []byte) ([]byte, error) {
	reversedKey := make([]byte, 8)
	for i := 0; i < 8; i++ {
		reversedKey[i] = p.reverseBits(key[i])
	}

	cipher, err := des.NewCipher(reversedKey)
	if err != nil {
		return nil, err
	}

	response := make([]byte, 16)
	cipher.Encrypt(response[0:8], challenge[0:8])
	cipher.Encrypt(response[8:16], challenge[8:16])

	return response, nil
}

func (p *VNCPlugin) reverseBits(b byte) byte {
	var result byte
	for i := 0; i < 8; i++ {
		result = (result << 1) | ((b >> i) & 1)
	}
	return result
}


func (p *VNCPlugin) identifyService(ctx context.Context, info *common.HostInfo) *ScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	common.LogDebug(fmt.Sprintf("VNC服务识别开始: %s", target))

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogDebug(fmt.Sprintf("VNC识别受限: %s, 原因: %s", target, reason))
		common.LogError(fmt.Sprintf("VNC识别 %s 受限: %s", target, reason))
		return &ScanResult{
			Success: false,
			Service: "vnc",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("VNC尝试连接: %s", target))
	conn, err := net.DialTimeout("tcp", target, time.Duration(common.Timeout)*time.Second)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("VNC连接失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "vnc",
			Error:   err,
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	common.LogDebug(fmt.Sprintf("VNC连接成功: %s", target))
	conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	common.LogDebug(fmt.Sprintf("VNC开始版本协商: %s", target))
	version, err := p.performHandshake(conn)
	if err != nil {
		common.LogDebug(fmt.Sprintf("VNC版本协商失败: %s, 错误: %v", target, err))
		return &ScanResult{
			Success: false,
			Service: "vnc",
			Error:   err,
		}
	}

	common.LogDebug(fmt.Sprintf("VNC版本协商成功: %s, 版本: %s", target, version))
	banner := fmt.Sprintf("VNC远程桌面服务 (%s)", version)
	common.LogDebug(fmt.Sprintf("VNC服务识别成功: %s", target))
	common.LogSuccess(fmt.Sprintf("VNC %s %s", target, banner))

	return &ScanResult{
		Success: true,
		Service: "vnc",
		Banner:  banner,
	}
}

func init() {
	// 使用高效注册方式：直接传递端口信息，避免实例创建
	RegisterPluginWithPorts("vnc", func() Plugin {
		return NewVNCPlugin()
	}, []int{5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909})
}
