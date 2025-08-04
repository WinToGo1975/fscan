package parsers

import (
	"sort"
	"strings"
)

/*
LegacyParser.go - 向后兼容的解析器包装层

提供与原 ParseIP.go 和 ParsePort.go 相同的函数签名，
内部委托给现代化的 TargetParser 实现。

这确保了现有代码无需修改即可使用新的解析器功能。
*/

// 全局解析器实例（线程安全）
var (
	globalTargetParser *TargetParser
	globalFileReader   *FileReader
)

// init 初始化全局解析器
func init() {
	globalFileReader = NewFileReader(nil)
	globalTargetParser = NewTargetParser(globalFileReader, DefaultTargetParserOptions())
}

// ParseIP 解析各种格式的IP地址（兼容原函数签名）
// 参数:
//   - host: 主机地址（可以是单个IP、IP范围、CIDR或常用网段简写）
//   - filename: 包含主机地址的文件名
//   - nohosts: 需要排除的主机地址列表
//
// 返回:
//   - []string: 解析后的IP地址列表
//   - error: 解析过程中的错误
func ParseIP(host string, filename string, nohosts ...string) ([]string, error) {
	// 构建输入参数
	input := &TargetInput{
		Host:      host,
		HostsFile: filename,
	}
	
	// 处理排除主机
	if len(nohosts) > 0 && nohosts[0] != "" {
		input.ExcludeHosts = nohosts[0]
	}

	// 使用新的解析器
	result, err := globalTargetParser.Parse(input, nil)
	if err != nil {
		return nil, err
	}

	// 检查是否有解析错误
	if !result.Success && len(result.Errors) > 0 {
		return nil, result.Errors[0]
	}

	// 返回解析的主机列表
	hosts := result.Config.Targets.Hosts

	// 合并主机端口组合中的主机（为了兼容性）
	for _, hp := range result.Config.Targets.HostPorts {
		if strings.Contains(hp, ":") {
			parts := strings.Split(hp, ":")
			if len(parts) >= 2 {
				hosts = append(hosts, parts[0])
			}
		}
	}

	// 去重并排序
	hosts = removeDuplicateStrings(hosts)
	sort.Strings(hosts)

	return hosts, nil
}

// ParsePort 解析端口配置字符串为端口号列表（兼容原函数签名）
// 参数:
//   - ports: 端口配置字符串
//
// 返回:
//   - []int: 解析后的端口号列表
func ParsePort(ports string) []int {
	if ports == "" {
		return nil
	}

	// 构建输入参数
	input := &TargetInput{
		Ports: ports,
	}

	// 使用新的解析器
	result, err := globalTargetParser.Parse(input, nil)
	if err != nil || !result.Success {
		// 如果解析失败，返回空列表（保持原函数行为）
		return nil
	}

	// 返回解析的端口列表
	portList := result.Config.Targets.Ports
	
	// 去重并排序
	portList = removeDuplicatePorts(portList)
	sort.Ints(portList)

	return portList
}

// ParseIPEx 扩展的IP解析函数，提供更多选项
func ParseIPEx(host string, filename string, options *TargetParserOptions, nohosts ...string) ([]string, error) {
	// 创建临时解析器
	tempParser := NewTargetParser(globalFileReader, options)
	
	// 构建输入参数
	input := &TargetInput{
		Host:      host,
		HostsFile: filename,
	}
	
	// 处理排除主机
	if len(nohosts) > 0 && nohosts[0] != "" {
		input.ExcludeHosts = nohosts[0]
	}

	// 解析
	result, err := tempParser.Parse(input, nil)
	if err != nil {
		return nil, err
	}

	if !result.Success && len(result.Errors) > 0 {
		return nil, result.Errors[0]
	}

	return result.Config.Targets.Hosts, nil
}

// ParsePortEx 扩展的端口解析函数，提供更多选项
func ParsePortEx(ports string, options *TargetParserOptions) ([]int, error) {
	// 创建临时解析器
	tempParser := NewTargetParser(globalFileReader, options)
	
	// 构建输入参数
	input := &TargetInput{
		Ports: ports,
	}

	// 解析
	result, err := tempParser.Parse(input, nil)
	if err != nil {
		return nil, err
	}

	if !result.Success && len(result.Errors) > 0 {
		return nil, result.Errors[0]
	}

	return result.Config.Targets.Ports, nil
}

// ParseTargets 解析完整的目标配置
func ParseTargets(input *TargetInput, options *TargetParserOptions) (*ParseResult, error) {
	var parser *TargetParser
	
	if options != nil {
		parser = NewTargetParser(globalFileReader, options)
	} else {
		parser = globalTargetParser
	}
	
	return parser.Parse(input, nil)
}

// 辅助函数

// removeDuplicateStrings 去重字符串切片
func removeDuplicateStrings(slice []string) []string {
	seen := make(map[string]struct{})
	var result []string

	for _, item := range slice {
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}

// removeDuplicatePorts 去重端口切片
func removeDuplicatePorts(slice []int) []int {
	seen := make(map[int]struct{})
	var result []int

	for _, item := range slice {
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}

// GetTargetParser 获取全局目标解析器实例
func GetTargetParser() *TargetParser {
	return globalTargetParser
}

// SetTargetParser 设置全局目标解析器实例
func SetTargetParser(parser *TargetParser) {
	globalTargetParser = parser
}

// GetFileReader 获取全局文件读取器实例
func GetFileReader() *FileReader {
	return globalFileReader
}

// SetFileReader 设置全局文件读取器实例
func SetFileReader(reader *FileReader) {
	globalFileReader = reader
}

// ValidateIP 验证IP地址格式
func ValidateIP(ip string) bool {
	valid, _ := globalTargetParser.validateHost(ip)
	return valid
}

// ValidatePort 验证端口号
func ValidatePort(port int) bool {
	return port >= 1 && port <= 65535
}

// ValidatePortRange 验证端口范围
func ValidatePortRange(startPort, endPort int) bool {
	return ValidatePort(startPort) && ValidatePort(endPort) && startPort <= endPort
}

// GetSupportedPortGroups 获取支持的端口组列表
func GetSupportedPortGroups() []string {
	return []string{"service", "db", "web", "all", "main"}
}

// ExpandPortGroup 展开端口组
func ExpandPortGroup(group string) string {
	return globalTargetParser.expandPortGroups(group)
}

// GetDefaultPorts 获取默认端口列表
func GetDefaultPorts() string {
	return globalTargetParser.options.DefaultPorts
}

// SetDefaultPorts 设置默认端口列表
func SetDefaultPorts(ports string) {
	if globalTargetParser.options != nil {
		globalTargetParser.options.DefaultPorts = ports
	}
}

// GetMaxTargets 获取最大目标数量限制
func GetMaxTargets() int {
	return globalTargetParser.options.MaxTargets
}

// SetMaxTargets 设置最大目标数量限制
func SetMaxTargets(max int) {
	if globalTargetParser.options != nil {
		globalTargetParser.options.MaxTargets = max
	}
}