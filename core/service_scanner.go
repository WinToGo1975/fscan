package core

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/common/parsers"
)

// ServiceScanStrategy 服务扫描策略
type ServiceScanStrategy struct {
	*BaseScanStrategy
}

// NewServiceScanStrategy 创建新的服务扫描策略
func NewServiceScanStrategy() *ServiceScanStrategy {
	return &ServiceScanStrategy{
		BaseScanStrategy: NewBaseScanStrategy("服务扫描", FilterService),
	}
}

// LogPluginInfo 重写以提供基于端口的插件过滤
func (s *ServiceScanStrategy) LogPluginInfo() {
	// 需要从命令行参数获取端口信息来进行过滤
	// 如果没有指定端口，使用默认端口进行过滤显示
	if common.Ports == "" || common.Ports == "all" {
		// 默认端口扫描：显示所有插件
		s.BaseScanStrategy.LogPluginInfo()
	} else {
		// 指定端口扫描：只显示匹配的插件
		s.showPluginsForSpecifiedPorts()
	}
}

// showPluginsForSpecifiedPorts 显示指定端口的匹配插件
func (s *ServiceScanStrategy) showPluginsForSpecifiedPorts() {
	allPlugins, isCustomMode := s.GetPlugins()

	// 解析端口
	ports := s.parsePortList(common.Ports)
	if len(ports) == 0 {
		s.BaseScanStrategy.LogPluginInfo()
		return
	}

	// 收集所有匹配的插件（去重）
	pluginSet := make(map[string]bool)
	for _, port := range ports {
		for _, pluginName := range allPlugins {
			if s.pluginExists(pluginName) {
				if s.isPluginApplicableToPort(pluginName, port) && s.isPluginPassesFilterType(pluginName, isCustomMode) {
					pluginSet[pluginName] = true
				}
			}
		}
	}

	// 转换为列表
	var applicablePlugins []string
	for pluginName := range pluginSet {
		applicablePlugins = append(applicablePlugins, pluginName)
	}

	// 输出结果
	if len(applicablePlugins) > 0 {
		if isCustomMode {
			common.LogBase(fmt.Sprintf("服务插件: 自定义指定 (%s)", strings.Join(applicablePlugins, ", ")))
		} else {
			common.LogBase(fmt.Sprintf("服务插件: %s", strings.Join(applicablePlugins, ", ")))
		}
	} else {
		common.LogBase("服务插件: 无可用插件")
	}
}

// parsePortList 解析端口列表
func (s *ServiceScanStrategy) parsePortList(portStr string) []int {
	if portStr == "" || portStr == "all" {
		return []int{}
	}

	ports := []int{} // 初始化为空切片而非nil
	parts := strings.Split(portStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if port, err := strconv.Atoi(part); err == nil {
			// 验证端口范围 1-65535（与 scanner.go 的 parsePort 保持一致）
			if port >= 1 && port <= 65535 {
				ports = append(ports, port)
			} else {
				common.LogError(fmt.Sprintf("端口超出范围: %d (有效范围: 1-65535)", port))
			}
		}
	}
	return ports
}

// Name 返回策略名称
func (s *ServiceScanStrategy) Name() string {
	return i18n.GetText("scan_strategy_service_name")
}

// Description 返回策略描述
func (s *ServiceScanStrategy) Description() string {
	return i18n.GetText("scan_strategy_service_desc")
}

// Execute 执行服务扫描策略
func (s *ServiceScanStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	// 验证扫描目标
	if info.Host == "" {
		common.LogError(i18n.GetText("parse_error_target_empty"))
		return
	}

	// 输出扫描开始信息
	s.LogScanStart()

	// 验证插件配置
	if err := s.ValidateConfiguration(); err != nil {
		common.LogError(err.Error())
		return
	}

	common.LogBase(i18n.GetText("scan_host_start"))

	// 输出插件信息（重写以提供端口过滤）
	s.LogPluginInfo()

	// 执行主机扫描流程
	s.performHostScan(config, state, info, ch, wg)
}

// performHostScan 执行主机扫描的完整流程
func (s *ServiceScanStrategy) performHostScan(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	// 发现目标主机和端口
	targetInfos, err := s.discoverTargets(info.Host, info)
	if err != nil {
		common.LogError(err.Error())
		return
	}

	// 执行漏洞扫描
	if len(targetInfos) > 0 {
		common.LogBase(i18n.GetText("scan_vulnerability_start"))
		// 显示即将使用的漏洞扫描插件
		s.LogVulnerabilityPluginInfo(targetInfos)
		ExecuteScanTasks(config, state, targetInfos, s, ch, wg)
	}
}

// PrepareTargets 准备目标信息
func (s *ServiceScanStrategy) PrepareTargets(info common.HostInfo) []common.HostInfo {
	// 发现目标主机和端口
	targetInfos, err := s.discoverTargets(info.Host, info)
	if err != nil {
		common.LogError(err.Error())
		return nil
	}
	return targetInfos
}

// LogVulnerabilityPluginInfo 输出服务扫描插件信息
func (s *ServiceScanStrategy) LogVulnerabilityPluginInfo(targets []common.HostInfo) {
	allPlugins, isCustomMode := s.GetPlugins()

	// 获取实际会被使用的插件列表
	servicePluginSet := make(map[string]bool)

	for _, pluginName := range allPlugins {
		// 使用统一插件系统检查插件存在性
		if !s.pluginExists(pluginName) {
			continue
		}

		// 检查插件是否通过过滤器类型检查
		if !s.isPluginPassesFilterType(pluginName, isCustomMode) {
			continue
		}

		// 检查插件是否适用于任意一个目标
		for _, target := range targets {
			if target.Port == 0 {
				continue
			}

			// 使用 host:port 信息检查插件适用性（Web插件需要host信息）
			if s.isPluginApplicableToPortWithHost(pluginName, target.Host, target.Port) {
				servicePluginSet[pluginName] = true
				break // 只要适用于一个目标就添加
			}
		}
	}

	// 转换为切片
	var servicePlugins []string
	for pluginName := range servicePluginSet {
		servicePlugins = append(servicePlugins, pluginName)
	}

	// 输出插件信息
	if len(servicePlugins) > 0 {
		common.LogBase(fmt.Sprintf("服务插件: %s", strings.Join(servicePlugins, ", ")))
	} else {
		common.LogBase(i18n.GetText("scan_no_service_plugins"))
	}
}

// =============================================================================
// 端口发现功能（从 PortDiscoveryService 合并）
// =============================================================================

// discoverTargets 发现目标主机和端口
func (s *ServiceScanStrategy) discoverTargets(hostInput string, baseInfo common.HostInfo) ([]common.HostInfo, error) {
	// 智能判断：如果是大CIDR且未禁用智能扫描，自动使用智能扫描
	if s.shouldUseSmartScan(hostInput) {
		return s.discoverTargetsWithSmartScan(hostInput, baseInfo)
	}

	// 标准流程：解析目标主机
	hosts, err := parsers.ParseIP(hostInput, common.HostsFile, common.ExcludeHosts)
	if err != nil {
		return nil, fmt.Errorf("解析目标失败: %w", err)
	}

	var targetInfos []common.HostInfo

	// 主机存活性检测和端口扫描
	if len(hosts) > 0 || len(common.HostPort) > 0 {
		// 主机存活检测
		if s.shouldPerformLivenessCheck(hosts) {
			hosts = CheckLive(hosts, false)
			common.LogBase(fmt.Sprintf("存活主机数: %d", len(hosts)))
		}

		// 端口扫描
		alivePorts := s.discoverAlivePorts(hosts)
		if len(alivePorts) > 0 {
			targetInfos = s.convertToTargetInfos(alivePorts, baseInfo)
		}
	}

	return targetInfos, nil
}

// shouldPerformLivenessCheck 判断是否需要执行存活性检测
func (s *ServiceScanStrategy) shouldPerformLivenessCheck(hosts []string) bool {
	return !common.DisablePing && len(hosts) > 1
}

// discoverAlivePorts 发现存活的端口
func (s *ServiceScanStrategy) discoverAlivePorts(hosts []string) []string {
	var alivePorts []string

	// 如果已经有明确指定的host:port，直接使用（让后续SmartIdentify统一验证和识别）
	if len(common.HostPort) > 0 {
		alivePorts = common.HostPort
		common.LogBase(fmt.Sprintf("存活端口数: %d", len(alivePorts)))
		common.HostPort = nil
		return alivePorts
	}

	// 根据扫描模式选择端口扫描方式
	if len(hosts) > 0 {
		alivePorts = EnhancedPortScan(hosts, common.Ports, common.Timeout)
		common.LogBase(fmt.Sprintf("存活端口数: %d", len(alivePorts)))
	}

	// UDP端口特殊处理（当前仅支持SNMP的161端口）
	udpPorts := s.handleUDPPorts(hosts)
	if len(udpPorts) > 0 {
		alivePorts = append(alivePorts, udpPorts...)
		common.LogBase(fmt.Sprintf("存活端口数: %d", len(alivePorts)))
	}

	return alivePorts
}

// convertToTargetInfos 将端口列表转换为目标信息
func (s *ServiceScanStrategy) convertToTargetInfos(ports []string, baseInfo common.HostInfo) []common.HostInfo {
	var infos []common.HostInfo

	for _, targetIP := range ports {
		hostParts := strings.Split(targetIP, ":")
		if len(hostParts) != 2 {
			common.LogError(fmt.Sprintf("无效的目标格式: %s", targetIP))
			continue
		}

		// 去除空格并过滤空值
		host := strings.TrimSpace(hostParts[0])
		portStr := strings.TrimSpace(hostParts[1])
		if host == "" || portStr == "" {
			common.LogError(fmt.Sprintf("无效的目标格式: %s", targetIP))
			continue
		}

		// 验证端口范围（与scanner.go中parsePort保持一致）
		port, err := strconv.Atoi(portStr)
		if err != nil {
			common.LogError(fmt.Sprintf("主机 %s 端口格式非法: %s", host, portStr))
			continue
		}
		if port < 1 || port > 65535 {
			common.LogError(fmt.Sprintf("主机 %s 端口超出范围: %d (有效范围: 1-65535)", host, port))
			continue
		}

		info := baseInfo
		info.Host = host
		info.Port = port
		// 深拷贝Info避免多个target共享slice底层数组
		if len(baseInfo.Info) > 0 {
			info.Info = append([]string(nil), baseInfo.Info...)
		}
		infos = append(infos, info)
	}

	return infos
}

// handleUDPPorts 处理UDP端口的特殊逻辑
func (s *ServiceScanStrategy) handleUDPPorts(hosts []string) []string {
	var udpPorts []string

	// 检查是否包含SNMP端口161
	portList := parsers.ParsePort(common.Ports)
	hasPort161 := false
	for _, port := range portList {
		if port == 161 {
			hasPort161 = true
			break
		}
	}

	// 如果端口列表包含161，则为每个主机添加UDP 161端口
	if hasPort161 {
		for _, host := range hosts {
			udpPorts = append(udpPorts, fmt.Sprintf("%s:161", host))
		}
		if len(udpPorts) > 0 {
			common.LogBase(i18n.GetText("scan_snmp_udp_ports_added"))
		}
	}

	return udpPorts
}

// =============================================================================
// 智能扫描相关功能
// =============================================================================

// shouldUseSmartScan 判断是否应该使用智能扫描
// 条件：1. 输入是 CIDR 格式  2. 网段 >= /24  3. 未禁用智能扫描
func (s *ServiceScanStrategy) shouldUseSmartScan(hostInput string) bool {
	// 如果用户明确禁用智能扫描，直接返回
	if common.NoSmartScan {
		return false
	}

	// 检查是否为 CIDR 格式
	if !strings.Contains(hostInput, "/") {
		return false
	}

	// 解析 CIDR
	_, ipNet, err := net.ParseCIDR(hostInput)
	if err != nil {
		return false
	}

	// 判断网段大小：只对 >= /24 的网段使用智能扫描
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return false // 只支持 IPv4
	}

	// /24 或更大的网段才使用智能扫描
	// /24 = 256 IP，/23 = 512 IP，/16 = 65536 IP，/8 = 1677万 IP
	return ones <= 24
}

// discoverTargetsWithSmartScan 使用智能扫描发现目标
func (s *ServiceScanStrategy) discoverTargetsWithSmartScan(cidrStr string, baseInfo common.HostInfo) ([]common.HostInfo, error) {
	common.LogInfo(fmt.Sprintf("检测到大网段 %s，自动启用智能扫描", cidrStr))

	// 调用智能扫描
	alivePorts := SmartPortScan(cidrStr, common.Ports, common.Timeout)

	if len(alivePorts) == 0 {
		common.LogBase("智能扫描未发现开放端口")
		return nil, nil
	}

	// 转换为目标信息
	targetInfos := s.convertToTargetInfos(alivePorts, baseInfo)
	return targetInfos, nil
}
