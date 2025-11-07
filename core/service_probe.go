package core

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/core/portfinger"
)

// 端口分类配置 - 参考 gonmap 的智能探测策略
var (
	// bypassHTTPPorts 跳过HTTP探测的端口（数据库、SMB等专用协议端口）
	// 对这些端口先使用专用探测器，而不是HTTP GET
	bypassHTTPPorts = []int{
		161, 137, 139, 135, 389, 443, 445, 548, // SMB, LDAP, HTTPS
		1433, 1521, 3306, 5432, 27017, 27018, // 数据库
		6379, 1883, 9042, 9092, 11211, // Redis, MQTT, Cassandra, Kafka, Memcached
		3389, 5900, // RDP, VNC
	}

	// sslPorts 需要SSL/TLS探测的端口
	sslPorts = []int{
		443, 444, 465, 563, 636, 989, 990, 992, 993, 994, 995, // 标准SSL端口
		2376, 3269, 5986, 8443, 7443, 9443, // Docker, LDAPS, WinRM-HTTPS, 常见HTTPS端口
	}
)

// PortFinger类型别名 - 简化引用
type (
	Probe = portfinger.Probe
	Match = portfinger.Match
)

// PortFinger全局访问 - 简化探测器访问
var (
	v           = portfinger.GetGlobalVScan()
	null        = portfinger.GetNullProbe()
	commonProbe = portfinger.GetCommonProbe()
	DecodeData  = portfinger.DecodeData
)

// ServiceInfo 定义服务识别的结果信息
type ServiceInfo struct {
	Name    string            // 服务名称,如 http、ssh 等
	Banner  string            // 服务返回的横幅信息
	Version string            // 服务版本号
	Extras  map[string]string // 其他额外信息,如操作系统、产品名等
}

// Result 定义单次探测的结果
type Result struct {
	Service Service           // 识别出的服务信息
	Banner  string            // 服务横幅
	Extras  map[string]string // 额外信息
	Send    []byte            // 发送的探测数据
	Recv    []byte            // 接收到的响应数据
}

// Service 定义服务的基本信息
type Service struct {
	Name   string            // 服务名称
	Extras map[string]string // 服务的额外属性
}

// Info 定义单个端口探测的上下文信息
type Info struct {
	Address string   // 目标IP地址
	Port    int      // 目标端口
	Conn    net.Conn // 网络连接
	Result  Result   // 探测结果
	Found   bool     // 是否成功识别服务
}

// SmartPortInfoScanner 智能服务识别器：保持nmap准确性，优化网络交互
type SmartPortInfoScanner struct {
	Address string
	Port    int
	Conn    net.Conn
	Timeout time.Duration
	info    *Info
}

// 预定义的基础探测器已在PortFinger.go中定义，这里不再重复定义

// NewSmartPortInfoScanner 创建智能服务识别器
func NewSmartPortInfoScanner(addr string, port int, conn net.Conn, timeout time.Duration) *SmartPortInfoScanner {
	return &SmartPortInfoScanner{
		Address: addr,
		Port:    port,
		Conn:    conn,
		Timeout: timeout,
		info: &Info{
			Address: addr,
			Port:    port,
			Conn:    conn,
			Result: Result{
				Service: Service{},
			},
		},
	}
}

// SmartIdentify 智能服务识别：Banner优先 + 优化的探测策略
// 返回值: (端口是否开放, 服务信息, 错误)
// 在代理模式下，通过实际数据交互验证端口是否真正开放
func (s *SmartPortInfoScanner) SmartIdentify() (bool, *ServiceInfo, error) {
	common.LogDebug(fmt.Sprintf("开始智能识别服务 %s:%d", s.Address, s.Port))

	// 第一阶段：读取初始Banner（大部分服务会主动发送）
	response, err := s.tryInitialBanner()

	// 代理模式验证：读取失败可能表示端口实际关闭
	if s.isProxyMode() {
		if err != nil || len(response) == 0 {
			common.LogDebug(fmt.Sprintf("代理模式：初始读取失败，发送验证探测包 %s:%d", s.Address, s.Port))
			// 发送探测包验证端口是否真正开放
			response, err = s.sendVerifyProbe()
			if err != nil || len(response) == 0 {
				common.LogDebug(fmt.Sprintf("代理模式：端口验证失败，判定为关闭 %s:%d", s.Address, s.Port))
				return false, nil, fmt.Errorf("port closed in proxy mode: %v", err)
			}
		}
	}

	// 端口开放，继续识别服务
	if s.info.Found {
		serviceInfo := s.buildServiceInfo()
		// SSL 多阶段探测
		serviceInfo = s.performSSLSecondStage(serviceInfo)
		return true, serviceInfo, nil
	}

	// 第二阶段：智能探测策略（减少探测器数量）
	s.smartProbeStrategy()

	// 构造返回结果
	serviceInfo := s.buildServiceInfo()

	// SSL 多阶段探测（对所有服务进行检查）
	serviceInfo = s.performSSLSecondStage(serviceInfo)

	return true, serviceInfo, nil
}

// tryInitialBanner 尝试读取服务主动发送的Banner
// 返回值: (响应数据, 错误)
func (s *SmartPortInfoScanner) tryInitialBanner() ([]byte, error) {
	// 读取初始响应
	response, err := s.info.Read()
	if err != nil {
		return nil, err
	}

	if len(response) > 0 {
		common.LogDebug(fmt.Sprintf("收到初始Banner: %d 字节", len(response)))

		// 使用原有的nmap指纹库解析Banner，保持准确性
		if s.info.tryProbes(response, []*Probe{null, commonProbe}) {
			common.LogDebug("Banner识别成功")
		}
	}

	return response, nil
}

// isProxyMode 检测是否在代理模式
func (s *SmartPortInfoScanner) isProxyMode() bool {
	return common.Socks5Proxy != "" || common.HttpProxy != ""
}

// sendVerifyProbe 发送验证探测包确认端口开放
// 在代理模式下，发送NULL探测并尝试读取响应
func (s *SmartPortInfoScanner) sendVerifyProbe() ([]byte, error) {
	// 使用NULL探测（空包）或GetRequest探测
	var probe *Probe
	if null != nil {
		probe = null
	} else if v.ProbesMapKName["GetRequest"].Name != "" {
		tmpProbe := v.ProbesMapKName["GetRequest"]
		probe = &tmpProbe
	} else {
		return nil, fmt.Errorf("no verify probe available")
	}

	probeData, err := DecodeData(probe.Data)
	if err != nil {
		common.LogDebug(fmt.Sprintf("探测数据解码失败: %v", err))
		// NULL探测数据为空，这是正常的
		probeData = []byte{}
	}

	// 发送探测包并读取响应
	common.LogDebug(fmt.Sprintf("发送验证探测包: %d 字节", len(probeData)))
	response := s.info.Connect(probeData)

	if len(response) == 0 {
		return nil, fmt.Errorf("no response from target")
	}

	common.LogDebug(fmt.Sprintf("收到验证响应: %d 字节", len(response)))

	// 尝试识别服务
	s.info.tryProbes(response, []*Probe{probe, commonProbe})

	return response, nil
}

// containsPort 检查端口是否在列表中
func containsPort(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// smartProbeStrategy 智能探测策略：根据端口类型选择最优探测顺序
// 参考 gonmap 的策略：不同端口使用不同的探测器优先级
func (s *SmartPortInfoScanner) smartProbeStrategy() {
	usedProbes := make(map[string]struct{})

	// 策略1：数据库/SMB等专用协议端口 - 跳过HTTP，直接用专用探测
	if containsPort(bypassHTTPPorts, s.Port) {
		common.LogDebug(fmt.Sprintf("端口 %d 跳过HTTP探测，使用专用协议探测", s.Port))

		// 先尝试端口专用探测器
		if s.tryPortSpecificProbes(usedProbes) {
			return
		}

		// SSL端口特殊处理
		if containsPort(sslPorts, s.Port) {
			if s.trySSLProbes(usedProbes) {
				return
			}
		}

		// 最后才尝试HTTP（某些端口可能支持多协议）
		s.tryHTTPProbes(usedProbes)
		return
	}

	// 策略2：SSL端口 - 优先SSL探测
	if containsPort(sslPorts, s.Port) {
		common.LogDebug(fmt.Sprintf("端口 %d 优先SSL探测", s.Port))

		if s.trySSLProbes(usedProbes) {
			return
		}

		// 回退到标准流程
		s.tryHTTPProbes(usedProbes)
		s.tryPortSpecificProbes(usedProbes)
		return
	}

	// 策略3：通用端口 - HTTP优先（Web服务最常见）
	common.LogDebug(fmt.Sprintf("端口 %d 使用标准探测顺序", s.Port))

	// HTTP探测优先
	if s.tryHTTPProbes(usedProbes) {
		return
	}

	// 端口专用探测
	if s.tryPortSpecificProbes(usedProbes) {
		return
	}

	// 通用探测器
	s.tryGenericProbes(usedProbes)
}

// tryPortSpecificProbes 尝试端口专用探测器（使用所有配置的探测器）
func (s *SmartPortInfoScanner) tryPortSpecificProbes(usedProbes map[string]struct{}) bool {
	portProbes := common.PortMap[s.Port]
	if len(portProbes) == 0 {
		return false
	}

	common.LogDebug(fmt.Sprintf("端口 %d 有 %d 个专用探测器", s.Port, len(portProbes)))

	for _, probeName := range portProbes {
		if _, used := usedProbes[probeName]; used {
			continue
		}
		usedProbes[probeName] = struct{}{}

		probe, exists := v.ProbesMapKName[probeName]
		if !exists {
			continue
		}

		probeData, err := DecodeData(probe.Data)
		if err != nil {
			continue
		}

		common.LogDebug(fmt.Sprintf("使用专用探测器: %s", probeName))
		response := s.info.Connect(probeData)
		if len(response) == 0 {
			continue
		}

		// 检查当前探测器
		s.info.GetInfo(response, &probe)
		if s.info.Found {
			return true
		}

		// 也检查通用匹配
		if s.info.tryProbes(response, []*Probe{commonProbe}) {
			return true
		}
	}

	return false
}

// trySSLProbes 尝试SSL/TLS探测器
func (s *SmartPortInfoScanner) trySSLProbes(usedProbes map[string]struct{}) bool {
	sslProbeNames := []string{"TLSSessionReq", "SSLSessionReq", "SSLv23SessionReq"}

	common.LogDebug("尝试SSL/TLS探测")

	for _, probeName := range sslProbeNames {
		if _, used := usedProbes[probeName]; used {
			continue
		}
		usedProbes[probeName] = struct{}{}

		probe, exists := v.ProbesMapKName[probeName]
		if !exists {
			continue
		}

		probeData, err := DecodeData(probe.Data)
		if err != nil || len(probeData) == 0 {
			continue
		}

		common.LogDebug(fmt.Sprintf("使用SSL探测器: %s", probeName))
		response := s.info.Connect(probeData)
		if len(response) == 0 {
			continue
		}

		s.info.GetInfo(response, &probe)
		if s.info.Found {
			return true
		}

		if s.info.tryProbes(response, []*Probe{commonProbe}) {
			return true
		}
	}

	return false
}

// tryHTTPProbes 尝试HTTP探测器
func (s *SmartPortInfoScanner) tryHTTPProbes(usedProbes map[string]struct{}) bool {
	httpProbeNames := []string{"GetRequest", "HTTPOptions"}

	common.LogDebug("尝试HTTP探测")

	for _, probeName := range httpProbeNames {
		if _, used := usedProbes[probeName]; used {
			continue
		}
		usedProbes[probeName] = struct{}{}

		probe, exists := v.ProbesMapKName[probeName]
		if !exists {
			continue
		}

		probeData, err := DecodeData(probe.Data)
		if err != nil || len(probeData) == 0 {
			continue
		}

		common.LogDebug(fmt.Sprintf("使用HTTP探测器: %s", probeName))
		response := s.info.Connect(probeData)
		if len(response) == 0 {
			continue
		}

		s.info.GetInfo(response, &probe)
		if s.info.Found {
			return true
		}

		if s.info.tryProbes(response, []*Probe{commonProbe}) {
			return true
		}
	}

	return false
}

// tryGenericProbes 尝试通用探测器
func (s *SmartPortInfoScanner) tryGenericProbes(usedProbes map[string]struct{}) {
	genericProbeNames := []string{"GenericLines", "NULL"}

	common.LogDebug("尝试通用探测器")

	for _, probeName := range genericProbeNames {
		if _, used := usedProbes[probeName]; used {
			continue
		}
		usedProbes[probeName] = struct{}{}

		probe, exists := v.ProbesMapKName[probeName]
		if !exists {
			continue
		}

		probeData, err := DecodeData(probe.Data)
		if err != nil {
			continue
		}

		common.LogDebug(fmt.Sprintf("使用通用探测器: %s", probeName))
		response := s.info.Connect(probeData)
		if len(response) == 0 {
			continue
		}

		s.info.GetInfo(response, &probe)
		if s.info.Found {
			return
		}

		s.info.tryProbes(response, []*Probe{commonProbe})
	}

	// 如果所有探测都失败，标记为未知服务
	if s.info.Result.Service.Name == "" {
		s.info.Result.Service.Name = "unknown"
	}
}

// performSSLSecondStage 执行 SSL 多阶段探测
// 参考 gonmap 的策略：ssl → ssl-specific probes → https
func (s *SmartPortInfoScanner) performSSLSecondStage(serviceInfo *ServiceInfo) *ServiceInfo {
	if serviceInfo.Name != "ssl" {
		// 不是SSL服务，直接返回
		return serviceInfo
	}

	common.LogDebug(fmt.Sprintf("检测到SSL服务，开始二次探测 %s:%d", s.Address, s.Port))

	// 第二阶段：SSL 专用探测器（如 RDP）
	sslSecondProbes := []string{"TerminalServerCookie", "TerminalServer"}
	for _, probeName := range sslSecondProbes {
		probe, exists := v.ProbesMapKName[probeName]
		if !exists {
			continue
		}

		probeData, err := DecodeData(probe.Data)
		if err != nil || len(probeData) == 0 {
			continue
		}

		common.LogDebug(fmt.Sprintf("使用SSL二次探测器: %s", probeName))
		response := s.info.Connect(probeData)
		if len(response) == 0 {
			continue
		}

		// 尝试识别服务
		s.info.GetInfo(response, &probe)
		if s.info.Found && s.info.Result.Service.Name != "ssl" {
			common.LogDebug(fmt.Sprintf("SSL二次探测成功识别: %s", s.info.Result.Service.Name))
			return s.buildServiceInfo()
		}
	}

	// 第三阶段：尝试 HTTPS（通过 TLS 发送 HTTP GET）
	if serviceInfo.Name == "ssl" {
		common.LogDebug("SSL二次探测未识别，尝试HTTPS探测")
		newServiceInfo := s.tryHTTPSProbe()
		if newServiceInfo != nil {
			return newServiceInfo
		}
	}

	return serviceInfo
}

// tryHTTPSProbe 尝试 HTTPS 探测
func (s *SmartPortInfoScanner) tryHTTPSProbe() *ServiceInfo {
	// 使用 GetRequest 探测器
	probe, exists := v.ProbesMapKName["GetRequest"]
	if !exists {
		return nil
	}

	probeData, err := DecodeData(probe.Data)
	if err != nil || len(probeData) == 0 {
		return nil
	}

	common.LogDebug("使用HTTPS探测（HTTP over TLS）")
	response := s.info.Connect(probeData)
	if len(response) == 0 {
		return nil
	}

	// 尝试识别服务
	s.info.GetInfo(response, &probe)
	if s.info.Found {
		serviceInfo := s.buildServiceInfo()
		// 自动转换 http → https
		if serviceInfo.Name == "http" {
			common.LogDebug("将 http 自动转换为 https")
			serviceInfo.Name = "https"
		}
		return serviceInfo
	}

	return nil
}

// buildServiceInfo 构建ServiceInfo结果
func (s *SmartPortInfoScanner) buildServiceInfo() *ServiceInfo {
	result := &s.info.Result

	serviceInfo := &ServiceInfo{
		Name:    result.Service.Name,
		Banner:  result.Banner,
		Version: result.Service.Extras["version"],
		Extras:  make(map[string]string),
	}

	// 复制额外信息
	for k, v := range result.Service.Extras {
		serviceInfo.Extras[k] = v
	}

	common.LogDebug(fmt.Sprintf("智能识别完成 %s:%d => %s", s.Address, s.Port, serviceInfo.Name))
	return serviceInfo
}

// PortInfo 执行端口服务识别的主要逻辑（保留作为完整版本的备用实现）
func (i *Info) PortInfo() {
	// 1. 首先尝试读取服务的初始响应
	if response, err := i.Read(); err == nil && len(response) > 0 {
		common.LogDebug(fmt.Sprintf("收到初始响应: %d 字节", len(response)))

		// 使用基础探测器检查响应
		common.LogDebug("尝试使用基础探测器(null/common)检查响应")
		if i.tryProbes(response, []*Probe{null, commonProbe}) {
			common.LogDebug("基础探测器匹配成功")
			return
		}
		common.LogDebug("基础探测器未匹配")
	} else if err != nil {
		common.LogDebug(fmt.Sprintf("读取初始响应失败: %v", err))
	}

	// 记录已使用的探测器,避免重复使用
	usedProbes := make(map[string]struct{})

	// 2. 尝试使用端口专用探测器
	common.LogDebug(fmt.Sprintf("尝试使用端口 %d 的专用探测器", i.Port))
	if i.processPortMapProbes(usedProbes) {
		common.LogDebug("端口专用探测器匹配成功")
		return
	}
	common.LogDebug("端口专用探测器未匹配")

	// 3. 使用默认探测器列表
	common.LogDebug("尝试使用默认探测器列表")
	if i.processDefaultProbes(usedProbes) {
		common.LogDebug("默认探测器匹配成功")
		return
	}
	common.LogDebug("默认探测器未匹配")

	// 4. 如果所有探测都失败,标记为未知服务
	if strings.TrimSpace(i.Result.Service.Name) == "" {
		common.LogDebug("未识别出服务,标记为 unknown")
		i.Result.Service.Name = "unknown"
	}
}

// tryProbes 尝试使用指定的探测器列表检查响应
func (i *Info) tryProbes(response []byte, probes []*Probe) bool {
	for _, probe := range probes {
		common.LogDebug(fmt.Sprintf("尝试探测器: %s", probe.Name))
		i.GetInfo(response, probe)
		if i.Found {
			common.LogDebug(fmt.Sprintf("探测器 %s 匹配成功", probe.Name))
			return true
		}
	}
	return false
}

// processPortMapProbes 处理端口映射中的专用探测器
func (i *Info) processPortMapProbes(usedProbes map[string]struct{}) bool {
	// 检查是否存在端口专用探测器
	if len(common.PortMap[i.Port]) == 0 {
		common.LogDebug(fmt.Sprintf("端口 %d 没有专用探测器", i.Port))
		return false
	}

	// 遍历端口专用探测器
	for _, name := range common.PortMap[i.Port] {
		common.LogDebug(fmt.Sprintf("尝试端口专用探测器: %s", name))
		usedProbes[name] = struct{}{}
		probe := v.ProbesMapKName[name]

		// 解码探测数据
		probeData, err := DecodeData(probe.Data)
		if err != nil || len(probeData) == 0 {
			common.LogDebug(fmt.Sprintf("探测器 %s 数据解码失败", name))
			continue
		}

		// 发送探测数据并获取响应
		common.LogDebug(fmt.Sprintf("发送探测数据: %d 字节", len(probeData)))
		if response := i.Connect(probeData); len(response) > 0 {
			common.LogDebug(fmt.Sprintf("收到响应: %d 字节", len(response)))

			// 使用当前探测器检查响应
			i.GetInfo(response, &probe)
			if i.Found {
				return true
			}

			// 根据探测器类型进行额外检查
			switch name {
			case "GenericLines":
				if i.tryProbes(response, []*Probe{null}) {
					return true
				}
			case "NULL":
				continue
			default:
				if i.tryProbes(response, []*Probe{commonProbe}) {
					return true
				}
			}
		}
	}
	return false
}

// processDefaultProbes 处理默认探测器列表
func (i *Info) processDefaultProbes(usedProbes map[string]struct{}) bool {
	failCount := 0
	const maxFailures = 10 // 最大失败次数

	// 遍历默认探测器列表
	for _, name := range common.DefaultMap {
		// 跳过已使用的探测器
		if _, used := usedProbes[name]; used {
			continue
		}

		probe := v.ProbesMapKName[name]
		probeData, err := DecodeData(probe.Data)
		if err != nil || len(probeData) == 0 {
			continue
		}

		// 发送探测数据并获取响应
		response := i.Connect(probeData)
		if len(response) == 0 {
			failCount++
			if failCount > maxFailures {
				return false
			}
			continue
		}

		// 使用当前探测器检查响应
		i.GetInfo(response, &probe)
		if i.Found {
			return true
		}

		// 根据探测器类型进行额外检查
		switch name {
		case "GenericLines":
			if i.tryProbes(response, []*Probe{null}) {
				return true
			}
		case "NULL":
			continue
		default:
			if i.tryProbes(response, []*Probe{commonProbe}) {
				return true
			}
		}

		// 尝试使用端口映射中的其他探测器
		if len(common.PortMap[i.Port]) > 0 {
			for _, mappedName := range common.PortMap[i.Port] {
				usedProbes[mappedName] = struct{}{}
				mappedProbe := v.ProbesMapKName[mappedName]
				i.GetInfo(response, &mappedProbe)
				if i.Found {
					return true
				}
			}
		}
	}
	return false
}

// GetInfo 分析响应数据并提取服务信息
func (i *Info) GetInfo(response []byte, probe *Probe) {
	common.LogDebug(fmt.Sprintf("开始分析响应数据,长度: %d", len(response)))

	// 响应数据有效性检查
	if len(response) <= 0 {
		common.LogDebug("响应数据为空")
		return
	}

	result := &i.Result
	var (
		softMatch Match
		softFound bool
	)

	// 处理主要匹配规则
	common.LogDebug(fmt.Sprintf("处理探测器 %s 的主要匹配规则", probe.Name))
	if matched, match := i.processMatches(response, probe.Matchs); matched {
		common.LogDebug("找到硬匹配")
		return
	} else if match != nil {
		common.LogDebug("找到软匹配")
		softFound = true
		softMatch = *match
	}

	// 处理回退匹配规则
	if probe.Fallback != "" {
		common.LogDebug(fmt.Sprintf("尝试回退匹配: %s", probe.Fallback))
		if fbProbe, ok := v.ProbesMapKName[probe.Fallback]; ok {
			if matched, match := i.processMatches(response, fbProbe.Matchs); matched {
				common.LogDebug("回退匹配成功")
				return
			} else if match != nil {
				common.LogDebug("找到回退软匹配")
				softFound = true
				softMatch = *match
			}
		}
	}

	// 处理未找到匹配的情况
	if !i.Found {
		common.LogDebug("未找到硬匹配,处理未匹配情况")
		i.handleNoMatch(response, result, softFound, softMatch)
	}
}

// processMatches 处理匹配规则集
func (i *Info) processMatches(response []byte, matches *[]Match) (bool, *Match) {
	common.LogDebug(fmt.Sprintf("开始处理匹配规则,共 %d 条", len(*matches)))
	var softMatch *Match

	for _, match := range *matches {
		if !match.MatchPattern(response) {
			continue
		}

		if !match.IsSoft {
			common.LogDebug(fmt.Sprintf("找到硬匹配: %s", match.Service))
			i.handleHardMatch(response, &match)
			return true, nil
		} else if softMatch == nil {
			common.LogDebug(fmt.Sprintf("找到软匹配: %s", match.Service))
			tmpMatch := match
			softMatch = &tmpMatch
		}
	}

	return false, softMatch
}

// handleHardMatch 处理硬匹配结果
func (i *Info) handleHardMatch(response []byte, match *Match) {
	common.LogDebug(fmt.Sprintf("处理硬匹配结果: %s", match.Service))
	result := &i.Result
	extras := match.ParseVersionInfo(response)
	extrasMap := extras.ToMap()

	result.Service.Name = match.Service
	result.Extras = extrasMap
	result.Banner = portfinger.TrimBanner(string(response))
	result.Service.Extras = extrasMap

	// 特殊处理 microsoft-ds 服务
	if result.Service.Name == "microsoft-ds" {
		common.LogDebug("特殊处理 microsoft-ds 服务")
		result.Service.Extras["hostname"] = result.Banner
	}

	i.Found = true
	common.LogDebug(fmt.Sprintf("服务识别结果: %s, Banner: %s", result.Service.Name, result.Banner))
}

// handleNoMatch 处理未找到匹配的情况
func (i *Info) handleNoMatch(response []byte, result *Result, softFound bool, softMatch Match) {
	common.LogDebug("处理未匹配情况")
	result.Banner = portfinger.TrimBanner(string(response))

	if !softFound {
		// 尝试识别 HTTP 服务（大小写不敏感）
		bannerLower := strings.ToLower(result.Banner)
		if strings.Contains(bannerLower, "http/") ||
			strings.Contains(bannerLower, "html") {
			common.LogDebug("识别为HTTP服务")
			result.Service.Name = "http"
		} else {
			common.LogDebug("未知服务")
			result.Service.Name = "unknown"
		}
	} else {
		common.LogDebug("使用软匹配结果")
		extras := softMatch.ParseVersionInfo(response)
		result.Service.Extras = extras.ToMap()
		result.Service.Name = softMatch.Service
		i.Found = true
		common.LogDebug(fmt.Sprintf("软匹配服务: %s", result.Service.Name))
	}
}

// Connect 发送数据并获取响应
func (i *Info) Connect(msg []byte) []byte {
	_ = i.Write(msg)
	reply, _ := i.Read()
	return reply
}

const WrTimeout = 3 // 默认读写超时时间(秒)

// Write 写入数据到连接
func (i *Info) Write(msg []byte) error {
	if i.Conn == nil {
		return nil
	}

	// 设置写入超时
	_ = i.Conn.SetWriteDeadline(time.Now().Add(time.Second * time.Duration(WrTimeout)))

	// 写入数据
	_, err := i.Conn.Write(msg)
	if err != nil && strings.Contains(err.Error(), "close") {
		// 关闭旧连接并清理
		oldConn := i.Conn
		i.Conn = nil
		_ = oldConn.Close()

		// 尝试重新连接 - 支持SOCKS5代理
		newConn, retryErr := common.WrapperTcpWithTimeout("tcp", fmt.Sprintf("%s:%d", i.Address, i.Port), time.Duration(6)*time.Second)
		if retryErr != nil {
			return retryErr
		}

		// 设置新连接并重试写入
		i.Conn = newConn
		_ = i.Conn.SetWriteDeadline(time.Now().Add(time.Second * time.Duration(WrTimeout)))
		_, err = i.Conn.Write(msg)

		// 如果重试写入失败，清理新连接
		if err != nil {
			_ = i.Conn.Close()
			i.Conn = nil
		}
	}

	// 记录发送的数据
	if err == nil {
		i.Result.Send = msg
	}

	return err
}

// Read 从连接读取响应
func (i *Info) Read() ([]byte, error) {
	if i.Conn == nil {
		return nil, nil
	}

	// 设置读取超时
	_ = i.Conn.SetReadDeadline(time.Now().Add(time.Second * time.Duration(WrTimeout)))

	// 读取数据
	result, err := readFromConn(i.Conn)
	if err != nil && strings.Contains(err.Error(), "close") {
		return result, err
	}

	// 记录接收到的数据
	if len(result) > 0 {
		i.Result.Recv = result
	}

	return result, err
}

// readFromConn 从连接读取数据的辅助函数
func readFromConn(conn net.Conn) ([]byte, error) {
	size := 2 * 1024 // 读取缓冲区大小
	var result []byte

	for {
		buf := make([]byte, size)
		count, err := conn.Read(buf)

		if count > 0 {
			result = append(result, buf[:count]...)
		}

		if err != nil {
			if len(result) > 0 {
				return result, nil
			}
			if errors.Is(err, io.EOF) {
				return result, nil
			}
			return result, err
		}

		if count < size {
			return result, nil
		}
	}
}
