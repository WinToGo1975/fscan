package services

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/IBM/sarama"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// KafkaErrorType Kafka错误分类
type KafkaErrorType int

const (
	KafkaErrorAuth    KafkaErrorType = iota // 认证错误 - 密码错误，不重试
	KafkaErrorNetwork                       // 网络错误 - 连接问题，可重试
	KafkaErrorUnknown                       // 未知错误
)

// KafkaTestResult Kafka测试结果
type KafkaTestResult struct {
	Client    sarama.Client
	ErrorType KafkaErrorType
	Error     error
}

// isKafkaNetworkError 判断是否为Kafka网络错误
func isKafkaNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Kafka网络错误关键词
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
		"kafka: client has run out of available brokers",
		"broker not available",
		"no available brokers",
		"connection closed",
		"eof",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isKafkaAuthError 判断是否为Kafka认证错误
func isKafkaAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// Kafka认证错误关键词
	authErrors := []string{
		"sasl authentication failed",
		"authentication failed",
		"invalid credentials",
		"unauthorized",
		"access denied",
		"invalid username or password",
		"sasl/plain authentication failed",
		"sasl/scram authentication failed",
		"authentication failure",
		"login failed",
		"invalid user credentials",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyKafkaError 分类Kafka错误
func classifyKafkaError(err error) KafkaErrorType {
	if err == nil {
		return KafkaErrorUnknown
	}
	
	if isKafkaAuthError(err) {
		return KafkaErrorAuth
	}
	
	if isKafkaNetworkError(err) {
		return KafkaErrorNetwork
	}
	
	return KafkaErrorUnknown
}

type KafkaPlugin struct {
	plugins.BasePlugin
}

func NewKafkaPlugin() *KafkaPlugin {
	return &KafkaPlugin{
		BasePlugin: plugins.NewBasePlugin("kafka"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *KafkaPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，Kafka默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // Kafka默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("Kafka并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("Kafka测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("Kafka上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "kafka", 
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
						// Kafka认证成功，关闭连接
						testResult.Client.Close()
						
						common.LogDebug(fmt.Sprintf("Kafka认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("Kafka %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "kafka",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == KafkaErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("Kafka认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == KafkaErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("Kafka网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("Kafka上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "kafka",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("Kafka网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("Kafka未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("Kafka worker完成: %s", target))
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
				Service: "kafka",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("Kafka暴力破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "kafka",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *KafkaPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	credentials := plugins.GenerateCredentials("kafka")
	if len(credentials) == 0 {
		return &plugins.Result{
			Success: false,
			Service: "kafka",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}


func (p *KafkaPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *KafkaTestResult {
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Kafka连接 %s:%s 受限: %s", info.Host, info.Ports, reason))
		common.LogDebug(fmt.Sprintf("Kafka发包限制阻止连接: %s:%s", info.Host, info.Ports))
		return &KafkaTestResult{
			Client:    nil,
			ErrorType: KafkaErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}
	
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second

	config := sarama.NewConfig()
	config.Net.DialTimeout = timeout
	config.Net.ReadTimeout = timeout
	config.Net.WriteTimeout = timeout
	config.Version = sarama.V2_0_0_0

	if cred.Username != "" || cred.Password != "" {
		config.Net.SASL.Enable = true
		config.Net.SASL.Mechanism = sarama.SASLTypePlaintext
		config.Net.SASL.User = cred.Username
		config.Net.SASL.Password = cred.Password
		config.Net.SASL.Handshake = true
	}

	brokers := []string{target}
	
	// 使用Context控制连接超时
	type kafkaResult struct {
		client sarama.Client
		err    error
	}

	resultChan := make(chan kafkaResult, 1)
	go func() {
		client, err := sarama.NewClient(brokers, config)
		resultChan <- kafkaResult{client: client, err: err}
	}()

	select {
	case result := <-resultChan:
		if result.err != nil {
			common.LogDebug(fmt.Sprintf("Kafka连接失败: %s, 错误: %v", target, result.err))
			// 计数TCP连接失败包
			common.IncrementTCPFailedPacketCount()
			
			// 分类错误类型
			errorType := classifyKafkaError(result.err)
			return &KafkaTestResult{
				Client:    nil,
				ErrorType: errorType,
				Error:     result.err,
			}
		}
		// 计数TCP连接成功包
		common.IncrementTCPSuccessPacketCount()
		common.LogDebug(fmt.Sprintf("Kafka连接成功: %s", target))
		return &KafkaTestResult{
			Client:    result.client,
			ErrorType: KafkaErrorUnknown, // 成功时错误类型无意义
			Error:     nil,
		}
	case <-ctx.Done():
		common.LogDebug(fmt.Sprintf("Kafka连接超时: %s", target))
		return &KafkaTestResult{
			Client:    nil,
			ErrorType: KafkaErrorNetwork,
			Error:     ctx.Err(),
		}
	}
}



func (p *KafkaPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("Kafka识别 %s 受限: %s", target, reason))
		return &plugins.Result{
			Success: false,
			Service: "kafka",
			Error:   fmt.Errorf("发包受限: %s", reason),
		}
	}

	// 尝试无认证连接
	emptyCred := plugins.Credential{Username: "", Password: ""}
	result := p.testCredential(ctx, info, emptyCred)
	if result != nil && result.Client != nil {
		defer result.Client.Close()
		banner := "Kafka (无认证)"
		common.LogSuccess(fmt.Sprintf("Kafka %s %s", target, banner))
		return &plugins.Result{
			Success: true,
			Service: "kafka",
			Banner:  banner,
		}
	}

	// 尝试简单认证检测
	config := sarama.NewConfig()
	config.Net.DialTimeout = time.Duration(common.Timeout) * time.Second
	config.Version = sarama.V2_0_0_0
	
	brokers := []string{target}
	client, err := sarama.NewClient(brokers, config)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		// 如果连接失败，尝试检查是否是Kafka协议错误
		if p.isKafkaProtocolError(err) {
			banner := "Kafka (需要认证)"
			common.LogSuccess(fmt.Sprintf("Kafka %s %s", target, banner))
			return &plugins.Result{
				Success: true,
				Service: "kafka",
				Banner:  banner,
			}
		}
		return &plugins.Result{
			Success: false,
			Service: "kafka",
			Error:   fmt.Errorf("无法识别为Kafka服务: %v", err),
		}
	}
	common.IncrementTCPSuccessPacketCount()
	defer client.Close()

	banner := "Kafka"
	common.LogSuccess(fmt.Sprintf("Kafka %s %s", target, banner))
	return &plugins.Result{
		Success: true,
		Service: "kafka",
		Banner:  banner,
	}
}

// isKafkaProtocolError 检查错误是否表示Kafka协议响应
func (p *KafkaPlugin) isKafkaProtocolError(err error) bool {
	errStr := strings.ToLower(err.Error())
	// Kafka常见的协议错误模式
	return strings.Contains(errStr, "sasl") ||
		   strings.Contains(errStr, "authentication") ||
		   strings.Contains(errStr, "kafka") ||
		   strings.Contains(errStr, "protocol") ||
		   strings.Contains(errStr, "broker")
}

func init() {
	plugins.RegisterWithPorts("kafka", func() plugins.Plugin {
		return NewKafkaPlugin()
	}, []int{9092, 9093, 9094})
}