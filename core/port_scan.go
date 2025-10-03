package core

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/output"
	"github.com/shadow1ng/fscan/common/parsers"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

// EnhancedPortScan 高性能端口扫描函数
func EnhancedPortScan(hosts []string, ports string, timeout int64) []string {
	// 解析端口和排除端口
	portList := parsers.ParsePort(ports)
	if len(portList) == 0 {
		common.LogError("无效端口: " + ports)
		return nil
	}

	// 预估排除端口数量，通常不会超过100个
	excludePorts := parsers.ParsePort(common.ExcludePorts)
	exclude := make(map[int]struct{}, len(excludePorts))
	for _, p := range excludePorts {
		exclude[p] = struct{}{}
	}

	// 计算总扫描数量
	totalTasks := 0
	for range hosts {
		for _, port := range portList {
			if _, excluded := exclude[port]; !excluded {
				totalTasks++
			}
		}
	}

	// 初始化端口扫描进度条
	if totalTasks > 0 && common.ShowProgress {
		description := fmt.Sprintf("端口扫描中（%d线程）", common.ThreadNum)
		common.InitProgressBar(int64(totalTasks), description)
	}

	// 初始化并发控制
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	to := time.Duration(timeout) * time.Second
	sem := semaphore.NewWeighted(int64(common.ThreadNum))
	var count int64
	var aliveMap sync.Map
	g, ctx := errgroup.WithContext(ctx)

	// 并发扫描所有目标
	for _, host := range hosts {
		for _, port := range portList {
			if _, excluded := exclude[port]; excluded {
				continue
			}

			host, port := host, port // 捕获循环变量
			addr := fmt.Sprintf("%s:%d", host, port)

			if err := sem.Acquire(ctx, 1); err != nil {
				break
			}

			g.Go(func() error {
				defer func() {
					sem.Release(1)
					// 更新端口扫描进度
					common.UpdateProgressBar(1)
				}()

				return scanSinglePort(host, port, addr, to, &count, &aliveMap)
			})
		}
	}

	_ = g.Wait()

	// 收集结果
	var aliveAddrs []string
	aliveMap.Range(func(key, _ interface{}) bool {
		addr, _ := key.(string) // Type assertion, bool check not needed
		aliveAddrs = append(aliveAddrs, addr)
		return true
	})

	// 完成端口扫描进度条
	if common.IsProgressActive() {
		common.FinishProgressBar()
	}

	common.LogBase(fmt.Sprintf("扫描完成，发现 %d 个开放端口", count))

	// 检查资源耗尽情况
	resourceErrors := common.GetResourceExhaustedCount()
	if resourceErrors > 0 {
		common.LogInfo(fmt.Sprintf("资源耗尽错误 %d 次，建议降低线程数(-t)或增加ulimit", resourceErrors))
	}

	return aliveAddrs
}

// connectWithRetry 带重试的TCP连接 - 只对资源耗尽错误重试
func connectWithRetry(addr string, timeout time.Duration, maxRetries int) (net.Conn, error) {
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		conn, err := common.WrapperTcpWithTimeout("tcp", addr, timeout)

		if err == nil {
			return conn, nil
		}

		lastErr = err

		// 只对资源耗尽类错误重试，端口关闭直接返回
		if !isResourceExhaustedError(err) {
			return nil, err
		}

		// 记录资源耗尽错误
		common.IncrementResourceExhaustedCount()

		// 指数退避：第1次等50ms，第2次等150ms
		if attempt < maxRetries-1 {
			waitTime := time.Duration(50*(attempt+1)) * time.Millisecond
			time.Sleep(waitTime)
		}
	}

	return nil, lastErr
}

// isResourceExhaustedError 判断是否为资源耗尽类错误
func isResourceExhaustedError(err error) bool {
	if err == nil {
		return false
	}

	errStr := err.Error()

	// 检测常见的资源耗尽错误
	resourceErrors := []string{
		"too many open files",             // 文件描述符耗尽
		"no buffer space available",       // 缓冲区耗尽
		"cannot assign requested address", // 本地端口耗尽
		"connection reset by peer",        // 可能是并发过高导致
		"发包受限",                            // 自定义的发包限制
	}

	for _, pattern := range resourceErrors {
		if strings.Contains(errStr, pattern) {
			return true
		}
	}

	return false
}

// buildServiceLogMessage 构建服务识别的日志信息
func buildServiceLogMessage(addr string, serviceInfo *ServiceInfo, isWeb bool) string {
	var sb strings.Builder
	sb.WriteString("端口开放 " + addr)

	if serviceInfo.Name != "unknown" {
		sb.WriteString(" [" + serviceInfo.Name + "]")
		if isWeb {
			sb.WriteString("(Web服务)")
		}
	}

	if serviceInfo.Version != "" {
		sb.WriteString(" 版本:" + serviceInfo.Version)
	}

	// 添加详细服务信息
	for k, v := range serviceInfo.Extras {
		if v == "" {
			continue
		}
		switch k {
		case "vendor_product":
			sb.WriteString(" 产品:" + v)
		case "os":
			sb.WriteString(" 系统:" + v)
		case "info":
			sb.WriteString(" 信息:" + v)
		}
	}

	if len(serviceInfo.Banner) > 0 && len(serviceInfo.Banner) < 100 {
		sb.WriteString(" Banner:[" + strings.TrimSpace(serviceInfo.Banner) + "]")
	}

	return sb.String()
}

// scanSinglePort 扫描单个端口并进行服务识别
func scanSinglePort(host string, port int, addr string, timeout time.Duration, count *int64, aliveMap *sync.Map) error {
	// 连接测试 - 带智能重试机制
	conn, err := connectWithRetry(addr, timeout, 3)

	if err != nil {
		// 只记录资源耗尽类错误，避免日志爆炸
		if isResourceExhaustedError(err) {
			common.LogDebug(fmt.Sprintf("连接 %s 失败（资源耗尽）: %v", addr, err))
		}
		return nil
	}
	defer func() { _ = conn.Close() }()

	// 记录开放端口（先记录到内存，延迟输出直到服务识别完成）
	atomic.AddInt64(count, 1)
	aliveMap.Store(addr, struct{}{})
	_ = common.SaveResult(&output.ScanResult{
		Time:    time.Now(),
		Type:    output.TypePort,
		Target:  host,
		Status:  "open",
		Details: map[string]interface{}{"port": port},
	})

	// 智能服务识别：保持准确性，优化网络交互
	serviceInfo, err := NewSmartPortInfoScanner(host, port, conn, timeout).SmartIdentify()
	if err == nil {
		// 构建结果详情
		details := map[string]interface{}{"port": port, "service": serviceInfo.Name}
		if serviceInfo.Version != "" {
			details["version"] = serviceInfo.Version
		}

		// 处理额外信息
		for k, v := range serviceInfo.Extras {
			if v == "" {
				continue
			}
			switch k {
			case "vendor_product":
				details["product"] = v
			case "os", "info":
				details[k] = v
			}
		}
		if len(serviceInfo.Banner) > 0 {
			details["banner"] = strings.TrimSpace(serviceInfo.Banner)
		}

		// 智能判断是否为Web服务
		isWeb := IsWebServiceByFingerprint(serviceInfo)
		if isWeb {
			details["is_web"] = true
			// 标记该端口为Web服务，后续会自动启用WebTitle和WebPOC
			MarkAsWebService(host, port, serviceInfo)
		}

		// 保存服务结果
		_ = common.SaveResult(&output.ScanResult{
			Time:    time.Now(),
			Type:    output.TypeService,
			Target:  host,
			Status:  "identified",
			Details: details,
		})

		// 构建并输出服务信息日志
		logMsg := buildServiceLogMessage(addr, serviceInfo, isWeb)
		common.LogInfo(logMsg)
	} else {
		// 服务识别失败时，尝试HTTP探测作为回退
		common.LogDebug(fmt.Sprintf("服务识别失败 %s: %v，回退到HTTP探测", addr, err))

		if !tryHTTPFallbackDetection(host, port, addr) {
			// HTTP探测也失败，只输出端口开放信息
			common.LogInfo("端口开放 " + addr)
		}
	}

	return nil
}

// tryHTTPFallbackDetection 尝试HTTP回退探测，返回是否成功识别为HTTP服务
func tryHTTPFallbackDetection(host string, port int, addr string) bool {
	// 使用WebDetection进行HTTP协议探测
	webDetector := GetWebPortDetector()
	if !webDetector.DetectHTTPServiceOnly(host, port) {
		return false
	}

	// HTTP探测成功，标记为Web服务
	webServiceInfo := &ServiceInfo{
		Name:    "http",
		Version: "",
		Banner:  "",
		Extras:  map[string]string{"detected_by": "http_probe"},
	}
	MarkAsWebService(host, port, webServiceInfo)

	// 保存HTTP服务结果
	details := map[string]interface{}{
		"port":        port,
		"service":     "http",
		"is_web":      true,
		"detected_by": "http_probe",
	}
	_ = common.SaveResult(&output.ScanResult{
		Time:    time.Now(),
		Type:    output.TypeService,
		Target:  host,
		Status:  "identified",
		Details: details,
	})

	common.LogInfo("端口开放 " + addr + " [http](HTTP探测)")
	return true
}
