package core

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shadow1ng/fscan/common"
)

// SmartScanConfig 智能扫描配置
type SmartScanConfig struct {
	ProbePositions []int    // C段探测位置，默认 [1, 2, 253, 254]
	ProbePorts     []int    // 探测端口，默认 [80]
	TCPTimeout     time.Duration // TCP超时
}

// DefaultSmartScanConfig 默认智能扫描配置
func DefaultSmartScanConfig() *SmartScanConfig {
	return &SmartScanConfig{
		ProbePositions: []int{1, 2, 253, 254},
		ProbePorts:     []int{80},
		TCPTimeout:     3 * time.Second,
	}
}

// ShouldUseSmartScan 判断是否应该使用智能扫描
// 自动检测大网段（/8, /16）
func ShouldUseSmartScan(cidr string) bool {
	if !strings.Contains(cidr, "/") {
		return false
	}

	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}

	ones, _ := ipNet.Mask.Size()
	// /8 或 /16 网段自动启用智能扫描
	return ones <= 16
}

// SmartScanResult 智能扫描结果
type SmartScanResult struct {
	AliveCIDRs []string // 存活的C段列表
	TotalProbe int      // 探测的IP数量
	AliveCount int      // 存活的C段数量
}

// SmartScanLargeCIDR 对大网段进行智能预扫描
// 只探测每个C段的特征IP位置，找出存活的C段
func SmartScanLargeCIDR(cidr string, config *SmartScanConfig) (*SmartScanResult, error) {
	if config == nil {
		config = DefaultSmartScanConfig()
	}

	// 解析CIDR
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("无效的CIDR: %w", err)
	}

	// 生成需要探测的C段列表
	cSegments := generateCSegments(ipNet)
	if len(cSegments) == 0 {
		return nil, fmt.Errorf("没有找到C段")
	}

	if !common.Silent {
		common.LogInfo(fmt.Sprintf("智能扫描: 检测到大网段 %s，共 %d 个C段", cidr, len(cSegments)))
		common.LogInfo(fmt.Sprintf("智能扫描: 探测位置 %v，端口 %v", config.ProbePositions, config.ProbePorts))
	}

	// 探测并统计存活的C段
	aliveCSegments := probeAndFilterCSegments(cSegments, config)

	result := &SmartScanResult{
		AliveCIDRs: aliveCSegments,
		TotalProbe: len(cSegments) * len(config.ProbePositions),
		AliveCount: len(aliveCSegments),
	}

	if !common.Silent {
		common.LogInfo(fmt.Sprintf("智能扫描: 完成，发现 %d/%d 个存活C段", result.AliveCount, len(cSegments)))
	}

	return result, nil
}

// generateCSegments 生成C段列表
func generateCSegments(ipNet *net.IPNet) []string {
	var segments []string

	ip := ipNet.IP.To4()
	if ip == nil {
		return segments
	}

	mask := ipNet.Mask
	ones, _ := mask.Size()

	if ones > 24 {
		// 小于C段，返回原网段
		return []string{ipNet.String()}
	}

	// 计算网段范围
	start := ip.Mask(mask)
	end := make(net.IP, len(start))
	copy(end, start)

	// 计算广播地址
	for i := range end {
		end[i] = start[i] | ^mask[i]
	}

	// 根据网段大小生成C段
	if ones <= 16 {
		// /8 或 /16 网段
		segments = generateCSegmentsFromRange(start, end)
	} else {
		// /17 到 /24
		segments = []string{fmt.Sprintf("%s/24", start.String())}
	}

	return segments
}

// generateCSegmentsFromRange 从IP范围生成C段列表
func generateCSegmentsFromRange(start, end net.IP) []string {
	var segments []string

	// 遍历所有可能的C段
	for a := int(start[0]); a <= int(end[0]); a++ {
		for b := int(start[1]); b <= int(end[1]); b++ {
			for c := int(start[2]); c <= int(end[2]); c++ {
				segments = append(segments, fmt.Sprintf("%d.%d.%d.0/24", a, b, c))
			}
		}
	}

	return segments
}

// probeAndFilterCSegments 探测并过滤存活的C段
func probeAndFilterCSegments(segments []string, config *SmartScanConfig) []string {
	var aliveMu sync.Mutex
	aliveMap := make(map[string]int) // 记录每个C段的存活数

	var wg sync.WaitGroup
	limiter := make(chan struct{}, common.ThreadNum) // 使用全局并发控制

	var probeCount int64

	for _, segment := range segments {
		// 解析C段
		_, ipNet, err := net.ParseCIDR(segment)
		if err != nil {
			continue
		}

		baseIP := ipNet.IP.To4()
		if baseIP == nil {
			continue
		}

		// 探测该C段的特征位置
		for _, pos := range config.ProbePositions {
			if pos < 0 || pos > 255 {
				continue
			}

			probeIP := fmt.Sprintf("%d.%d.%d.%d", baseIP[0], baseIP[1], baseIP[2], pos)

			wg.Add(1)
			limiter <- struct{}{}

			go func(ip, seg string) {
				defer func() {
					<-limiter
					wg.Done()
				}()

				atomic.AddInt64(&probeCount, 1)

				// TCP探测
				if probeTCP(ip, config.ProbePorts, config.TCPTimeout) {
					aliveMu.Lock()
					aliveMap[seg]++
					aliveMu.Unlock()
				}
			}(probeIP, segment)
		}
	}

	wg.Wait()

	// 收集存活的C段
	var aliveSegments []string
	for seg := range aliveMap {
		aliveSegments = append(aliveSegments, seg)
	}

	return aliveSegments
}

// probeTCP TCP端口探测
func probeTCP(ip string, ports []int, timeout time.Duration) bool {
	for _, port := range ports {
		addr := fmt.Sprintf("%s:%d", ip, port)
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

// ExpandSmartScanResult 将智能扫描结果展开为IP列表
func ExpandSmartScanResult(result *SmartScanResult) ([]string, error) {
	if result == nil || len(result.AliveCIDRs) == 0 {
		return nil, nil
	}

	var allIPs []string

	for _, cidr := range result.AliveCIDRs {
		ips, err := expandCIDR(cidr)
		if err != nil {
			continue
		}
		allIPs = append(allIPs, ips...)
	}

	return allIPs, nil
}

// expandCIDR 展开CIDR为IP列表
func expandCIDR(cidr string) ([]string, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	var ips []string
	for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip); incIP(ip) {
		ips = append(ips, ip.String())
	}

	// 移除网络地址和广播地址
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}

	return ips, nil
}

// incIP IP地址递增
func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
