package core

import (
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/panjf2000/ants/v2"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/output"
	"github.com/shadow1ng/fscan/common/parsers"
)

// resultCollector 结果收集器，用于并发安全地收集扫描结果
// 使用 mutex+slice 替代 sync.Map，在写多读少场景下性能更好
type resultCollector struct {
	mu    sync.Mutex
	addrs []string
}

// Add 添加一个扫描结果
func (c *resultCollector) Add(addr string) {
	c.mu.Lock()
	c.addrs = append(c.addrs, addr)
	c.mu.Unlock()
}

// Remove 移除一个扫描结果（用于撤销误判的开放端口）
func (c *resultCollector) Remove(addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// 查找并移除匹配的地址
	for i, a := range c.addrs {
		if a == addr {
			// 快速删除：将最后一个元素移到当前位置，然后截断
			c.addrs[i] = c.addrs[len(c.addrs)-1]
			c.addrs = c.addrs[:len(c.addrs)-1]
			return
		}
	}
}

// GetAll 获取所有结果（返回副本，调用者可以安全修改）
func (c *resultCollector) GetAll() []string {
	c.mu.Lock()
	result := make([]string, len(c.addrs))
	copy(result, c.addrs)
	c.mu.Unlock()
	return result
}

// scanTask 扫描任务信息
type scanTask struct {
	host string
	port int
	addr string
}

// failedPortInfo 失败端口信息
type failedPortInfo struct {
	Host string
	Port int
	Addr string
}

// failedPortCollector 失败端口收集器，用于记录需要重扫的端口
type failedPortCollector struct {
	mu    sync.Mutex
	ports []failedPortInfo
}

// Add 添加失败的端口
func (f *failedPortCollector) Add(host string, port int, addr string) {
	f.mu.Lock()
	f.ports = append(f.ports, failedPortInfo{
		Host: host,
		Port: port,
		Addr: addr,
	})
	f.mu.Unlock()
}

// GetAll 获取所有失败的端口
func (f *failedPortCollector) GetAll() []failedPortInfo {
	f.mu.Lock()
	result := make([]failedPortInfo, len(f.ports))
	copy(result, f.ports)
	f.mu.Unlock()
	return result
}

// Count 获取失败端口数量
func (f *failedPortCollector) Count() int {
	f.mu.Lock()
	count := len(f.ports)
	f.mu.Unlock()
	return count
}

// estimateScanTime 估算扫描时间
// 参数: totalTasks - 总任务数, threads - 线程数, timeout - 超时时间(秒)
// 返回: 估算的扫描时间(秒)
func estimateScanTime(totalTasks int, threads int, timeout int64) int64 {
	if totalTasks == 0 || threads == 0 {
		return 0
	}

	// 假设约50%的端口会快速返回关闭状态（平均耗时 timeout/4）
	// 约50%的端口需要完整超时（耗时 timeout）
	// 因此平均每个任务耗时 = timeout * 0.5 * (0.25 + 1.0) = timeout * 0.625
	avgTaskTime := float64(timeout) * 0.625

	// 计算需要多少批次（向上取整）
	parallelBatches := math.Ceil(float64(totalTasks) / float64(threads))

	// 总时间 = 批次数 × 平均任务时间
	estimatedSeconds := int64(parallelBatches * avgTaskTime)

	return estimatedSeconds
}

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

	// 计算总扫描数量：优化算法，避免双重循环
	// 先计算有效端口数（排除后的），然后乘以主机数
	validPortCount := 0
	for _, port := range portList {
		if _, excluded := exclude[port]; !excluded {
			validPortCount++
		}
	}
	totalTasks := len(hosts) * validPortCount

	// 估算并显示扫描时间
	if totalTasks > 0 {
		estimatedTime := estimateScanTime(totalTasks, common.ThreadNum, timeout)
		common.LogBase(fmt.Sprintf("开始端口扫描，共 %d 个任务，预计耗时 %d 秒（%d 分钟）",
			totalTasks, estimatedTime, estimatedTime/60))
	}

	// 初始化端口扫描进度条
	if totalTasks > 0 && common.ShowProgress {
		description := fmt.Sprintf("端口扫描中（%d线程）", common.ThreadNum)
		common.InitProgressBar(int64(totalTasks), description)
	}

	// 初始化并发控制
	to := time.Duration(timeout) * time.Second
	var count int64
	collector := &resultCollector{}
	failedCollector := &failedPortCollector{}
	var wg sync.WaitGroup

	// 创建 ants goroutine 池
	pool, err := ants.NewPoolWithFunc(common.ThreadNum, func(task interface{}) {
		defer wg.Done()
		taskInfo, _ := task.(scanTask)
		scanSinglePort(taskInfo.host, taskInfo.port, taskInfo.addr, to, &count, collector, failedCollector)
		// 更新端口扫描进度
		common.UpdateProgressBar(1)
	}, ants.WithPreAlloc(true))
	if err != nil {
		common.LogError(fmt.Sprintf("创建线程池失败: %v", err))
		return nil
	}
	defer pool.Release()

	// 根据配置选择扫描顺序：端口喷洒 vs IP优先
	schedulePortScansWithPool(hosts, portList, exclude, pool, &wg, common.PortSpray)

	// 收集结果
	aliveAddrs := collector.GetAll()

	// 完成端口扫描进度条
	if common.IsProgressActive() {
		common.FinishProgressBar()
	}

	common.LogBase(fmt.Sprintf("扫描完成，发现 %d 个开放端口", count))

	// 检查资源耗尽情况和失败端口
	resourceErrors := common.GetResourceExhaustedCount()
	failedCount := failedCollector.Count()

	if failedCount > 0 {
		common.LogInfo(fmt.Sprintf("检测到 %d 个端口首次扫描失败，开始二次验证扫描...", failedCount))

		// 对失败的端口进行二次扫描（低并发+长超时）
		recovered := retryFailedPorts(failedCollector.GetAll(), to*2, 50, &count)
		aliveAddrs = append(aliveAddrs, recovered...)

		if len(recovered) > 0 {
			common.LogInfo(fmt.Sprintf("二次扫描成功恢复 %d 个端口（漏报率: %.1f%%）",
				len(recovered), float64(len(recovered))/float64(failedCount)*100))
		}
	}

	if resourceErrors > 0 {
		common.LogInfo(fmt.Sprintf("资源耗尽错误 %d 次，建议降低线程数(-t)或增加ulimit", resourceErrors))
	}

	return aliveAddrs
}

// schedulePortScansWithPool 使用 ants.Pool 调度端口扫描任务
// 支持两种扫描顺序：IP优先（默认）和 端口喷洒（portSpray=true）
func schedulePortScansWithPool(hosts []string, portList []int, exclude map[int]struct{},
	pool *ants.PoolWithFunc, wg *sync.WaitGroup, portSpray bool) {

	if portSpray {
		// 端口喷洒模式：Port1全部IP → Port2全部IP → ...
		// 优势：流量均匀分布，避免单IP限速，更快发现常见开放端口
		for _, port := range portList {
			if _, excluded := exclude[port]; excluded {
				continue
			}

			for _, host := range hosts {
				addr := fmt.Sprintf("%s:%d", host, port)
				task := scanTask{
					host: host,
					port: port,
					addr: addr,
				}

				wg.Add(1)
				_ = pool.Invoke(task)
			}
		}
	} else {
		// IP优先模式：IP1全部端口 → IP2全部端口 → ...（默认行为）
		for _, host := range hosts {
			for _, port := range portList {
				if _, excluded := exclude[port]; excluded {
					continue
				}

				addr := fmt.Sprintf("%s:%d", host, port)
				task := scanTask{
					host: host,
					port: port,
					addr: addr,
				}

				wg.Add(1)
				_ = pool.Invoke(task)
			}
		}
	}

	// 等待所有任务完成
	wg.Wait()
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
func scanSinglePort(host string, port int, addr string, timeout time.Duration, count *int64, collector *resultCollector, failedCollector *failedPortCollector) {
	// 连接测试 - 带智能重试机制
	conn, err := connectWithRetry(addr, timeout, 3)

	if err != nil {
		// 记录失败的端口（可能是临时错误，值得二次扫描）
		if isResourceExhaustedError(err) {
			common.LogDebug(fmt.Sprintf("连接 %s 失败（资源耗尽）: %v", addr, err))
			failedCollector.Add(host, port, addr)
		} else if strings.Contains(err.Error(), "i/o timeout") {
			// 超时也可能是网络抖动，值得重试
			failedCollector.Add(host, port, addr)
		}
		return
	}
	defer func() { _ = conn.Close() }()

	// 记录开放端口（先记录到内存，延迟输出直到服务识别完成）
	atomic.AddInt64(count, 1)
	collector.Add(addr)
	portResult := &output.ScanResult{
		Time:    time.Now(),
		Type:    output.TypePort,
		Target:  host,
		Status:  "open",
		Details: map[string]interface{}{"port": port},
	}
	_ = common.SaveResult(portResult)

	// 智能服务识别：保持准确性，优化网络交互
	// 在代理模式下，通过实际数据交互验证端口是否真正开放
	isOpen, serviceInfo, err := NewSmartPortInfoScanner(host, port, conn, timeout).SmartIdentify()

	// 端口实际关闭（代理模式误报）
	if !isOpen {
		common.LogDebug(fmt.Sprintf("端口 %s 在代理模式下验证为关闭，撤销记录", addr))
		// 撤销之前的记录
		atomic.AddInt64(count, -1)
		collector.Remove(addr)
		// 注意：已保存的 portResult 无法撤销，但这是可接受的（日志完整性）
		return
	}

	// 端口开放，处理服务识别结果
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

// SmartPortScan 启发式大网段扫描（适用于/16或/24网段）
// 第一阶段：稀疏探测（只探测部分IP和端口）
// 第二阶段：对存活网段进行全量扫描
func SmartPortScan(cidrStr string, ports string, timeout int64) []string {
	if common.NoSmartScan {
		// 用户明确禁用智能扫描，回退到标准扫描
		common.LogDebug("智能扫描已禁用（-no-smart），使用标准扫描模式")
		// 需要先解析CIDR为IP列表
		hosts, err := parsers.ParseIP(cidrStr, "")
		if err != nil {
			common.LogError(fmt.Sprintf("解析目标 %s 失败: %v", cidrStr, err))
			return nil
		}
		return EnhancedPortScan(hosts, ports, timeout)
	}

	common.LogBase(fmt.Sprintf("启动智能扫描模式: %s", cidrStr))

	// 解析CIDR
	_, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		common.LogError(fmt.Sprintf("无效的CIDR: %s", cidrStr))
		return nil
	}

	// 判断网段大小
	ones, bits := ipNet.Mask.Size()
	if bits == 32 && ones > 24 {
		// 小于/24的网段（如/25-/32），直接全量扫描
		common.LogInfo("网段小于/24，使用标准扫描")
		hosts, _ := parsers.ParseIP(cidrStr, "")
		return EnhancedPortScan(hosts, ports, timeout)
	}

	common.LogInfo(fmt.Sprintf("启发式探测配置: 探测IP %v, 探测端口 %v",
		common.SmartProbeIPs, common.SmartProbePorts))

	// 第一阶段：稀疏探测
	probeHosts := generateProbeHosts(ipNet, common.SmartProbeIPs)
	common.LogBase(fmt.Sprintf("阶段1: 稀疏探测 %d 个IP", len(probeHosts)))

	// 使用探测端口进行快速扫描
	probePortsStr := formatPorts(common.SmartProbePorts)
	aliveResults := EnhancedPortScan(probeHosts, probePortsStr, timeout)

	if len(aliveResults) == 0 {
		common.LogBase("稀疏探测未发现存活主机，跳过全量扫描")
		return nil
	}

	// 分析存活的网段
	aliveCIDRs := analyzeAliveNetworks(aliveResults, ones)
	common.LogBase(fmt.Sprintf("发现 %d 个存活网段: %v", len(aliveCIDRs), aliveCIDRs))

	// 第二阶段：对存活网段进行全量扫描
	var allResults []string
	for _, cidr := range aliveCIDRs {
		common.LogInfo(fmt.Sprintf("阶段2: 全量扫描网段 %s", cidr))
		hosts, err := parsers.ParseIP(cidr, "")
		if err != nil {
			common.LogError(fmt.Sprintf("解析网段 %s 失败: %v", cidr, err))
			continue
		}
		results := EnhancedPortScan(hosts, ports, timeout)
		allResults = append(allResults, results...)
	}

	common.LogBase(fmt.Sprintf("智能扫描完成，共发现 %d 个开放端口", len(allResults)))
	return allResults
}

// generateProbeHosts 生成探测主机列表
// 对每个/24网段，只探测指定的IP（如.1和.254）
func generateProbeHosts(ipNet *net.IPNet, probeIPs []uint) []string {
	var hosts []string

	// 获取网段的起始IP
	ip := make(net.IP, len(ipNet.IP))
	copy(ip, ipNet.IP)

	// 计算/24网段数量
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return hosts // 只支持IPv4
	}

	if ones >= 24 {
		// 单个/24或更小，直接探测指定IP
		for _, lastOctet := range probeIPs {
			probeIP := make(net.IP, len(ip))
			copy(probeIP, ip)
			probeIP[3] = byte(lastOctet)
			if ipNet.Contains(probeIP) {
				hosts = append(hosts, probeIP.String())
			}
		}
	} else {
		// 大于/24，需要遍历多个/24网段
		// 计算有多少个/24
		numC := 1 << (24 - ones)
		for c := 0; c < numC; c++ {
			// 为每个/24创建探测IP
			for _, lastOctet := range probeIPs {
				probeIP := make(net.IP, len(ip))
				copy(probeIP, ip)
				probeIP[2] = byte((int(ip[2]) + c) % 256)
				probeIP[3] = byte(lastOctet)
				if ipNet.Contains(probeIP) {
					hosts = append(hosts, probeIP.String())
				}
			}
		}
	}

	return hosts
}

// analyzeAliveNetworks 分析存活主机，返回存活的/24网段列表
func analyzeAliveNetworks(aliveAddrs []string, maskBits int) []string {
	networkSet := make(map[string]bool)

	for _, addr := range aliveAddrs {
		// 提取IP部分（去除端口）
		parts := strings.Split(addr, ":")
		if len(parts) < 1 {
			continue
		}
		ip := net.ParseIP(parts[0])
		if ip == nil {
			continue
		}

		// 生成/24 CIDR
		ip = ip.To4()
		if ip == nil {
			continue
		}
		network := fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
		networkSet[network] = true
	}

	// 转换为切片
	var cidrs []string
	for cidr := range networkSet {
		cidrs = append(cidrs, cidr)
	}
	return cidrs
}

// formatPorts 将端口列表格式化为字符串（逗号分隔）
func formatPorts(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	var portStrs []string
	for _, port := range ports {
		portStrs = append(portStrs, fmt.Sprintf("%d", port))
	}
	return strings.Join(portStrs, ",")
}

// retryFailedPorts 对失败的端口进行二次扫描（低并发+长超时）
func retryFailedPorts(failedPorts []failedPortInfo, timeout time.Duration, concurrency int, count *int64) []string {
	if len(failedPorts) == 0 {
		return nil
	}

	recovered := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	common.LogDebug(fmt.Sprintf("二次扫描：%d个端口，并发=%d，超时=%v", len(failedPorts), concurrency, timeout))

	for _, fp := range failedPorts {
		wg.Add(1)
		sem <- struct{}{} // 获取并发槽位

		go func(info failedPortInfo) {
			defer func() {
				wg.Done()
				<-sem // 释放并发槽位
			}()

			// 二次尝试连接（不使用重试，直接一次连接）
			conn, err := common.WrapperTcpWithTimeout("tcp", info.Addr, timeout)
			if err != nil {
				// 二次扫描仍失败，确认端口关闭或不可达
				common.LogDebug(fmt.Sprintf("二次扫描 %s 仍失败: %v", info.Addr, err))
				return
			}
			defer func() { _ = conn.Close() }()

			// 成功恢复！
			atomic.AddInt64(count, 1)
			mu.Lock()
			recovered = append(recovered, info.Addr)
			mu.Unlock()

			// 记录恢复的端口
			_ = common.SaveResult(&output.ScanResult{
				Time:    time.Now(),
				Type:    output.TypePort,
				Target:  info.Host,
				Status:  "open",
				Details: map[string]interface{}{
					"port":      info.Port,
					"recovered": true, // 标记为二次扫描恢复的
				},
			})

			common.LogInfo(fmt.Sprintf("二次扫描成功 %s [已恢复]", info.Addr))

			// 尝试服务识别（二次扫描不需要验证端口开放状态）
			isOpen, serviceInfo, err := NewSmartPortInfoScanner(info.Host, info.Port, conn, timeout).SmartIdentify()
			if isOpen && err == nil && serviceInfo.Name != "unknown" {
				details := map[string]interface{}{
					"port":      info.Port,
					"service":   serviceInfo.Name,
					"recovered": true,
				}
				if serviceInfo.Version != "" {
					details["version"] = serviceInfo.Version
				}

				_ = common.SaveResult(&output.ScanResult{
					Time:    time.Now(),
					Type:    output.TypeService,
					Target:  info.Host,
					Status:  "identified",
					Details: details,
				})
			}
		}(fp)
	}

	wg.Wait()
	return recovered
}
