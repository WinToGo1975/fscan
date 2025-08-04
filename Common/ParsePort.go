package Common

/*
ParsePort.go - 端口解析器（重构版）

此文件现在作为向后兼容的包装层，内部委托给新的parsers模块。
原有的端口解析逻辑已迁移到parsers/TargetParser.go中，
提供更好的错误处理、线程安全和功能扩展。

向后兼容性：
- 保持原有函数签名不变
- 保持原有返回值格式
- 支持所有原有功能（端口范围、预定义端口组等）
*/

import (
	"github.com/shadow1ng/fscan/Common/parsers"
)

// ParsePort 解析端口配置字符串为端口号列表（向后兼容包装函数）
// 参数:
//   - ports: 端口配置字符串（可以是单个端口、端口范围或预定义组）
//
// 返回:
//   - []int: 解析后的端口号列表
func ParsePort(ports string) []int {
	// 委托给新的parsers模块
	portList := parsers.ParsePort(ports)
	
	// 记录解析结果
	if len(portList) > 0 {
		LogBase(GetText("valid_port_count", len(portList)))
	}
	
	return portList
}

// removeDuplicate 对整数切片进行去重（已弃用）
// 此函数已迁移到parsers模块，保留以确保向后兼容性
func removeDuplicate(old []int) []int {
	// 使用parsers模块的去重功能
	temp := make(map[int]struct{})
	var result []int

	for _, item := range old {
		if _, exists := temp[item]; !exists {
			temp[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}
