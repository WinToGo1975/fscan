package services

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// MongoDBErrorType MongoDB错误分类
type MongoDBErrorType int

const (
	MongoDBErrorAuth    MongoDBErrorType = iota // 认证错误 - 密码错误，不重试
	MongoDBErrorNetwork                         // 网络错误 - 连接问题，可重试
	MongoDBErrorUnknown                         // 未知错误
)

// MongoDBTestResult MongoDB测试结果
type MongoDBTestResult struct {
	Client    *mongo.Client
	ErrorType MongoDBErrorType
	Error     error
}

// isMongoDBNetworkError 判断是否为MongoDB网络错误
func isMongoDBNetworkError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// MongoDB网络错误关键词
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
		"server selection timeout",
		"connection pool closed",
		"no reachable servers",
		"topology",
		"network error",
	}
	
	for _, keyword := range networkErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// isMongoDBAuthError 判断是否为MongoDB认证错误
func isMongoDBAuthError(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := strings.ToLower(err.Error())
	
	// MongoDB认证错误关键词
	authErrors := []string{
		"authentication failed",
		"auth mechanism",
		"unauthorized",
		"scram",
		"credential",
		"invalid username",
		"invalid password",
		"login failed",
		"access denied",
		"authentication mechanism",
		"sasl",
		"mongo auth",
		"bad auth",
		"wrong credentials",
	}
	
	for _, keyword := range authErrors {
		if strings.Contains(errStr, keyword) {
			return true
		}
	}
	
	return false
}

// classifyMongoDBError 分类MongoDB错误
func classifyMongoDBError(err error) MongoDBErrorType {
	if err == nil {
		return MongoDBErrorUnknown
	}
	
	if isMongoDBAuthError(err) {
		return MongoDBErrorAuth
	}
	
	if isMongoDBNetworkError(err) {
		return MongoDBErrorNetwork
	}
	
	return MongoDBErrorUnknown
}

type MongoDBPlugin struct {
	plugins.BasePlugin
}

func NewMongoDBPlugin() *MongoDBPlugin {
	return &MongoDBPlugin{
		BasePlugin: plugins.NewBasePlugin("mongodb"),
	}
}

// testCredentialsConcurrently 并发测试多个凭据
func (p *MongoDBPlugin) testCredentialsConcurrently(ctx context.Context, info *common.HostInfo, credentials []plugins.Credential) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 使用ModuleThreadNum控制并发度，MongoDB默认20并发
	concurrency := common.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 20  // MongoDB默认并发度
	}
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	common.LogDebug(fmt.Sprintf("MongoDB并发暴力破解开始: %s, 凭据数量: %d, 并发度: %d", target, len(credentials), concurrency))
	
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
				common.LogDebug(fmt.Sprintf("MongoDB测试凭据: %s %s:%s", target, cred.Username, cred.Password))
				
				// 检查Context是否被取消
				select {
				case <-ctx.Done():
					common.LogDebug(fmt.Sprintf("MongoDB上下文取消: %s", target))
					resultChan <- &plugins.Result{
						Success: false,
						Service: "mongodb", 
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
						// MongoDB认证成功，关闭连接
						testResult.Client.Disconnect(ctx)
						
						common.LogDebug(fmt.Sprintf("MongoDB认证成功: %s %s:%s", target, cred.Username, cred.Password))
						common.LogSuccess(fmt.Sprintf("MongoDB %s %s:%s", target, cred.Username, cred.Password))

						resultChan <- &plugins.Result{
							Success:  true,
							Service:  "mongodb",
							Username: cred.Username,
							Password: cred.Password,
						}
						return
					}
					
					// 失败了，判断错误类型
					if testResult != nil {
						if testResult.ErrorType == MongoDBErrorAuth {
							// 认证错误，不重试
							common.LogDebug(fmt.Sprintf("MongoDB认证失败(密码错误): %s %s:%s", target, cred.Username, cred.Password))
							break
						} else if testResult.ErrorType == MongoDBErrorNetwork {
							// 网络错误，可以重试
							if attempt < maxRetries-1 {
								common.LogDebug(fmt.Sprintf("MongoDB网络错误(重试 %d/%d): %s %s:%s, 错误: %v", attempt+1, maxRetries, target, cred.Username, cred.Password, testResult.Error))
								
								// 检查Context是否被取消
								select {
								case <-ctx.Done():
									common.LogDebug(fmt.Sprintf("MongoDB上下文取消，停止重试: %s", target))
									resultChan <- &plugins.Result{
										Success: false,
										Service: "mongodb",
										Error:   ctx.Err(),
									}
									return
								case <-time.After(retryDelay):
									// 继续下次重试
								}
							} else {
								// 重试次数用完
								common.LogDebug(fmt.Sprintf("MongoDB网络错误(重试失败): %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							}
						} else {
							// 未知错误，不重试
							common.LogDebug(fmt.Sprintf("MongoDB未知错误: %s %s:%s, 错误: %v", target, cred.Username, cred.Password, testResult.Error))
							break
						}
					}
				}
			}
			// 该worker没有找到有效凭据
			common.LogDebug(fmt.Sprintf("MongoDB worker完成: %s", target))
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
				Service: "mongodb",
				Error:   ctx.Err(),
			}
		}
	}

	// 所有凭据都失败
	common.LogDebug(fmt.Sprintf("MongoDB暴力破解完成，未发现弱密码: %s", target))
	return &plugins.Result{
		Success: false,
		Service: "mongodb",
		Error:   fmt.Errorf("未发现弱密码"),
	}
}

func (p *MongoDBPlugin) Scan(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	if common.DisableBrute {
		return p.identifyService(ctx, info)
	}

	// 首先检测未授权访问
	common.LogDebug(fmt.Sprintf("MongoDB检测未授权访问: %s", target))
	isUnauth, err := p.mongodbUnauth(ctx, info)
	if err != nil {
		common.LogDebug(fmt.Sprintf("MongoDB未授权检测失败: %s, 错误: %v", target, err))
		return &plugins.Result{
			Success: false,
			Service: "mongodb",
			Error:   err,
		}
	}

	if isUnauth {
		common.LogDebug(fmt.Sprintf("MongoDB发现未授权访问: %s", target))
		common.LogSuccess(fmt.Sprintf("MongoDB %s 未授权访问", target))
		return &plugins.Result{
			Success: true,
			Service: "mongodb",
			Banner:  "未授权访问",
		}
	}

	// 如果需要认证，使用并发方式尝试常见凭据
	common.LogDebug(fmt.Sprintf("MongoDB需要认证，开始生成凭据: %s", target))
	credentials := plugins.GenerateCredentials("mongodb")
	if len(credentials) == 0 {
		return &plugins.Result{
			Success: false,
			Service: "mongodb",
			Error:   fmt.Errorf("没有可用的测试凭据"),
		}
	}

	common.LogDebug(fmt.Sprintf("MongoDB开始并发暴力破解: %s, 凭据数量: %d", target, len(credentials)))
	
	// 使用多线程并发测试凭据
	return p.testCredentialsConcurrently(ctx, info, credentials)
}

func (p *MongoDBPlugin) identifyService(ctx context.Context, info *common.HostInfo) *plugins.Result {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)

	// 尝试检测MongoDB服务
	isUnauth, err := p.mongodbUnauth(ctx, info)
	if err != nil {
		return &plugins.Result{
			Success: false,
			Service: "mongodb",
			Error:   err,
		}
	}

	// 如果能获得MongoDB响应（无论是否授权），都说明是MongoDB服务
	if isUnauth {
		common.LogSuccess(fmt.Sprintf("MongoDB %s 未授权访问", target))
		return &plugins.Result{
			Success: true,
			Service: "mongodb",
			Banner:  "未授权访问",
		}
	} else {
		common.LogSuccess(fmt.Sprintf("MongoDB %s 需要认证", target))
		return &plugins.Result{
			Success: true,
			Service: "mongodb",
			Banner:  "需要认证",
		}
	}
}

// mongodbUnauth 检测MongoDB未授权访问 - 基于原始工作版本
func (p *MongoDBPlugin) mongodbUnauth(ctx context.Context, info *common.HostInfo) (bool, error) {
	msgPacket := p.createOpMsgPacket()
	queryPacket := p.createOpQueryPacket()

	realhost := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 尝试OP_MSG查询
	reply, err := p.checkMongoAuth(ctx, realhost, msgPacket)
	if err != nil {
		// 失败则尝试OP_QUERY查询
		reply, err = p.checkMongoAuth(ctx, realhost, queryPacket)
		if err != nil {
			return false, err
		}
	}

	// 检查响应结果 - 基于原始版本的检测逻辑
	if strings.Contains(reply, "totalLinesWritten") {
		return true, nil
	}

	// 如果能收到响应但不包含预期内容，说明是MongoDB但需要认证
	if len(reply) > 0 {
		return false, nil // 是MongoDB，但需要认证
	}

	return false, fmt.Errorf("无法识别为MongoDB服务")
}

// checkMongoAuth 检查MongoDB认证状态 - 基于原始工作版本
func (p *MongoDBPlugin) checkMongoAuth(ctx context.Context, address string, packet []byte) (string, error) {
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("MongoDB连接 %s 受限: %s", address, reason))
		return "", fmt.Errorf("发包受限: %s", reason)
	}
	
	// 创建连接超时上下文
	connCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	// 使用带超时的连接
	var d net.Dialer
	conn, err := d.DialContext(connCtx, "tcp", address)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		return "", fmt.Errorf("连接失败: %v", err)
	}
	// 连接成功，计数TCP成功包
	common.IncrementTCPSuccessPacketCount()
	defer conn.Close()

	// 检查上下文是否已取消
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}

	// 设置读写超时
	if err := conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second)); err != nil {
		return "", fmt.Errorf("设置超时失败: %v", err)
	}

	// 发送查询包
	if _, err := conn.Write(packet); err != nil {
		return "", fmt.Errorf("发送查询失败: %v", err)
	}

	// 再次检查上下文是否已取消
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}

	// 读取响应
	reply := make([]byte, 2048)
	count, err := conn.Read(reply)
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("读取响应失败: %v", err)
	}

	if count == 0 {
		return "", fmt.Errorf("收到空响应")
	}

	return string(reply[:count]), nil
}

// createOpMsgPacket 创建OP_MSG查询包 - 直接使用原始工作版本
func (p *MongoDBPlugin) createOpMsgPacket() []byte {
	return []byte{
		0x69, 0x00, 0x00, 0x00, // messageLength
		0x39, 0x00, 0x00, 0x00, // requestID
		0x00, 0x00, 0x00, 0x00, // responseTo
		0xdd, 0x07, 0x00, 0x00, // opCode OP_MSG
		0x00, 0x00, 0x00, 0x00, // flagBits
		// sections db.adminCommand({getLog: "startupWarnings"})
		0x00, 0x54, 0x00, 0x00, 0x00, 0x02, 0x67, 0x65, 0x74, 0x4c, 0x6f, 0x67, 0x00, 0x10, 0x00, 0x00, 0x00, 0x73, 0x74, 0x61, 0x72, 0x74, 0x75, 0x70, 0x57, 0x61, 0x72, 0x6e, 0x69, 0x6e, 0x67, 0x73, 0x00, 0x02, 0x24, 0x64, 0x62, 0x00, 0x06, 0x00, 0x00, 0x00, 0x61, 0x64, 0x6d, 0x69, 0x6e, 0x00, 0x03, 0x6c, 0x73, 0x69, 0x64, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x05, 0x69, 0x64, 0x00, 0x10, 0x00, 0x00, 0x00, 0x04, 0x6e, 0x81, 0xf8, 0x8e, 0x37, 0x7b, 0x4c, 0x97, 0x84, 0x4e, 0x90, 0x62, 0x5a, 0x54, 0x3c, 0x93, 0x00, 0x00,
	}
}

// createOpQueryPacket 创建OP_QUERY查询包 - 直接使用原始工作版本
func (p *MongoDBPlugin) createOpQueryPacket() []byte {
	return []byte{
		0x48, 0x00, 0x00, 0x00, // messageLength
		0x02, 0x00, 0x00, 0x00, // requestID
		0x00, 0x00, 0x00, 0x00, // responseTo
		0xd4, 0x07, 0x00, 0x00, // opCode OP_QUERY
		0x00, 0x00, 0x00, 0x00, // flags
		0x61, 0x64, 0x6d, 0x69, 0x6e, 0x2e, 0x24, 0x63, 0x6d, 0x64, 0x00, // fullCollectionName admin.$cmd
		0x00, 0x00, 0x00, 0x00, // numberToSkip
		0x01, 0x00, 0x00, 0x00, // numberToReturn
		// query db.adminCommand({getLog: "startupWarnings"})
		0x21, 0x00, 0x00, 0x00, 0x2, 0x67, 0x65, 0x74, 0x4c, 0x6f, 0x67, 0x00, 0x10, 0x00, 0x00, 0x00, 0x73, 0x74, 0x61, 0x72, 0x74, 0x75, 0x70, 0x57, 0x61, 0x72, 0x6e, 0x69, 0x6e, 0x67, 0x73, 0x00, 0x00,
	}
}

// testCredential 测试MongoDB凭据，返回详细结果用于并发处理
func (p *MongoDBPlugin) testCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) *MongoDBTestResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	// 检查发包限制
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(fmt.Sprintf("MongoDB连接 %s 受限: %s", target, reason))
		common.LogDebug(fmt.Sprintf("MongoDB发包限制阻止连接: %s", target))
		return &MongoDBTestResult{
			Client:    nil,
			ErrorType: MongoDBErrorNetwork,
			Error:     fmt.Errorf("发包限制: %s", reason),
		}
	}

	common.LogDebug(fmt.Sprintf("MongoDB开始连接: %s %s:%s", target, cred.Username, cred.Password))
	
	// 构建MongoDB连接URI
	var uri string
	if cred.Username != "" && cred.Password != "" {
		uri = fmt.Sprintf("mongodb://%s:%s@%s:%s/?connectTimeoutMS=%d000&serverSelectionTimeoutMS=%d000",
			cred.Username, cred.Password, info.Host, info.Ports, common.Timeout, common.Timeout)
		common.LogDebug(fmt.Sprintf("MongoDB使用认证连接URI: %s", target))
	} else if cred.Username != "" {
		// 对于有用户名但密码为空的情况，仍然尝试认证
		uri = fmt.Sprintf("mongodb://%s:@%s:%s/?connectTimeoutMS=%d000&serverSelectionTimeoutMS=%d000",
			cred.Username, info.Host, info.Ports, common.Timeout, common.Timeout)
		common.LogDebug(fmt.Sprintf("MongoDB使用空密码认证URI: %s", target))
	} else {
		// 无用户名的情况，尝试无认证连接
		uri = fmt.Sprintf("mongodb://%s:%s/?connectTimeoutMS=%d000&serverSelectionTimeoutMS=%d000",
			info.Host, info.Ports, common.Timeout, common.Timeout)
		common.LogDebug(fmt.Sprintf("MongoDB使用无认证连接URI: %s", target))
	}

	// 创建客户端选项
	clientOptions := options.Client().ApplyURI(uri)
	
	// 创建带超时的上下文
	authCtx, cancel := context.WithTimeout(ctx, time.Duration(common.Timeout)*time.Second)
	defer cancel()

	common.LogDebug(fmt.Sprintf("MongoDB尝试连接: %s", target))
	
	// 连接到MongoDB
	client, err := mongo.Connect(authCtx, clientOptions)
	if err != nil {
		common.IncrementTCPFailedPacketCount()
		common.LogDebug(fmt.Sprintf("MongoDB连接失败: %s, 错误: %v", target, err))
		errorType := classifyMongoDBError(err)
		return &MongoDBTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}
	
	// 连接成功，计数TCP成功包
	common.IncrementTCPSuccessPacketCount()
	common.LogDebug(fmt.Sprintf("MongoDB连接建立成功: %s", target))

	// 测试连接 - 尝试ping数据库
	common.LogDebug(fmt.Sprintf("MongoDB开始ping测试: %s", target))
	err = client.Ping(authCtx, nil)
	if err != nil {
		// ping失败，但已经连接成功了，不需要额外计数
		common.LogDebug(fmt.Sprintf("MongoDB ping失败: %s, 错误: %v", target, err))
		client.Disconnect(authCtx)
		errorType := classifyMongoDBError(err)
		return &MongoDBTestResult{
			Client:    nil,
			ErrorType: errorType,
			Error:     err,
		}
	}

	common.LogDebug(fmt.Sprintf("MongoDB ping成功: %s", target))
	
	return &MongoDBTestResult{
		Client:    client,
		ErrorType: MongoDBErrorUnknown, // 成功时错误类型无意义
		Error:     nil,
	}
}

// testMongoCredential 使用官方MongoDB驱动测试凭据 - 兼容性方法
func (p *MongoDBPlugin) testMongoCredential(ctx context.Context, info *common.HostInfo, cred plugins.Credential) bool {
	testResult := p.testCredential(ctx, info, cred)
	if testResult != nil && testResult.Client != nil {
		testResult.Client.Disconnect(ctx)
		return true
	}
	return false
}

func init() {
	plugins.RegisterWithPorts("mongodb", func() plugins.Plugin {
		return NewMongoDBPlugin()
	}, []int{27017, 27018, 27019})
}