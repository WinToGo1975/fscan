package core

import (
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/parsers"
)

// ParseTargetHosts 智能解析目标主机
// 自动检测大网段并应用智能扫描优化
func ParseTargetHosts(host string, hostsFile string, excludeHosts string) ([]string, error) {
	// 检查是否为CIDR格式且为大网段
	if strings.Contains(host, "/") && ShouldUseSmartScan(host) {
		// 大网段：使用智能扫描
		result, err := SmartScanLargeCIDR(host, nil)
		if err != nil {
			// 智能扫描失败，降级为标准解析
			if !common.Silent {
				common.LogInfo("智能扫描失败，降级为标准扫描")
			}
			return parsers.ParseIP(host, hostsFile, excludeHosts)
		}

		// 智能扫描成功，展开存活的C段
		if result != nil && len(result.AliveCIDRs) > 0 {
			hosts, err := ExpandSmartScanResult(result)
			if err != nil {
				return parsers.ParseIP(host, hostsFile, excludeHosts)
			}

			// 应用排除规则
			if excludeHosts != "" {
				excludeList, _ := parsers.ParseIP(excludeHosts, "", "")
				hosts = excludeHostsFromList(hosts, excludeList)
			}

			return hosts, nil
		}

		// 没有存活的C段，返回空列表
		if !common.Silent {
			common.LogInfo("智能扫描未发现存活的C段")
		}
		return []string{}, nil
	}

	// 标准解析：单个IP、小网段、域名等
	return parsers.ParseIP(host, hostsFile, excludeHosts)
}

// excludeHostsFromList 从主机列表中排除指定主机
func excludeHostsFromList(hosts, excludeList []string) []string {
	if len(excludeList) == 0 {
		return hosts
	}

	excludeMap := make(map[string]struct{})
	for _, exclude := range excludeList {
		excludeMap[exclude] = struct{}{}
	}

	var result []string
	for _, host := range hosts {
		if _, found := excludeMap[host]; !found {
			result = append(result, host)
		}
	}

	return result
}
