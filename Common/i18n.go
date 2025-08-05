package Common

import (
	"fmt"
)

// 支持的语言类型
const (
	LangZH = "zh" // 中文
	LangEN = "en" // 英文
)

// 简化的多语言文本映射，只保留最常用的消息
var i18nMap = map[string]map[string]string{
	// 核心系统消息
	"system_init": {
		LangZH: "系统初始化",
		LangEN: "System initialization",
	},
	"scan_start": {
		LangZH: "开始扫描",
		LangEN: "Starting scan",
	},
	"scan_complete": {
		LangZH: "扫描完成",
		LangEN: "Scan completed",
	},
	"target_found": {
		LangZH: "发现目标: %s",
		LangEN: "Target found: %s",
	},
	"error_occurred": {
		LangZH: "发生错误: %v",
		LangEN: "Error occurred: %v",
	},
	
	// 解析相关消息
	"parse_ip_error": {
		LangZH: "IP解析失败",
		LangEN: "IP parsing failed",
	},
	"parse_port_error": {
		LangZH: "端口解析失败",
		LangEN: "Port parsing failed",
	},
	"host_port_parsed": {
		LangZH: "解析到端口: %s",
		LangEN: "Parsed port: %s",
	},
	"final_valid_hosts": {
		LangZH: "有效主机数量: %d",
		LangEN: "Valid hosts count: %d",
	},
	"valid_port_count": {
		LangZH: "有效端口数量: %d",
		LangEN: "Valid ports count: %d",
	},
	
	// 输出相关消息
	"output_init_success": {
		LangZH: "输出系统初始化成功",
		LangEN: "Output system initialized successfully",
	},
	"output_init_failed": {
		LangZH: "初始化输出系统失败: %v",
		LangEN: "Failed to initialize output system: %v",
	},
	"save_result_success": {
		LangZH: "结果保存成功: %s",
		LangEN: "Results saved successfully: %s",
	},
	
	// 网络相关消息
	"connection_failed": {
		LangZH: "连接失败",
		LangEN: "Connection failed",
	},
	"timeout_error": {
		LangZH: "连接超时",
		LangEN: "Connection timeout",
	},
	"proxy_error": {
		LangZH: "代理连接失败",
		LangEN: "Proxy connection failed",
	},
	
	// 扫描结果消息
	"port_open": {
		LangZH: "开放端口: %d",
		LangEN: "Open port: %d",
	},
	"service_detected": {
		LangZH: "检测到服务: %s",
		LangEN: "Service detected: %s",
	},
	"vulnerability_found": {
		LangZH: "发现漏洞: %s",
		LangEN: "Vulnerability found: %s",
	},
	
	// 通用状态消息
	"success": {
		LangZH: "成功",
		LangEN: "Success",
	},
	"failed": {
		LangZH: "失败",
		LangEN: "Failed",
	},
	"loading": {
		LangZH: "加载中...",
		LangEN: "Loading...",
	},
	"completed": {
		LangZH: "已完成",
		LangEN: "Completed",
	},
}

// GetText 根据当前语言获取对应的文本
func GetText(key string, args ...interface{}) string {
	// 获取当前语言设置
	lang := Language
	if lang == "" {
		lang = LangZH // 默认中文
	}
	
	// 查找文本映射
	if textMap, exists := i18nMap[key]; exists {
		if text, langExists := textMap[lang]; langExists {
			// 如果有参数，使用fmt.Sprintf格式化
			if len(args) > 0 {
				return fmt.Sprintf(text, args...)
			}
			return text
		}
		// 如果当前语言不存在，fallback到中文
		if text, exists := textMap[LangZH]; exists {
			if len(args) > 0 {
				return fmt.Sprintf(text, args...)
			}
			return text
		}
	}
	
	// 如果找不到对应的文本，返回key本身
	if len(args) > 0 {
		return fmt.Sprintf(key+" %v", args)
	}
	return key
}

// IsValidLanguage 检查语言代码是否有效
func IsValidLanguage(lang string) bool {
	return lang == LangZH || lang == LangEN
}

// GetSupportedLanguages 获取支持的语言列表
func GetSupportedLanguages() []string {
	return []string{LangZH, LangEN}
}

// SetLanguage 设置当前语言
func SetLanguage(lang string) {
	if IsValidLanguage(lang) {
		Language = lang
	}
}

// GetCurrentLanguage 获取当前语言
func GetCurrentLanguage() string {
	if Language == "" {
		return LangZH
	}
	return Language
}

// T 是GetText的简化版本
func T(key string, args ...interface{}) string {
	return GetText(key, args...)
}

// FormatMessage 格式化消息（内联简单消息的替代方法）
func FormatMessage(template string, args ...interface{}) string {
	// 对于简单的消息，直接使用fmt.Sprintf
	if len(args) > 0 {
		return fmt.Sprintf(template, args...)
	}
	return template
}

// 常用的内联消息函数（替代低频使用的映射）
func MsgConnecting(target string) string {
	if Language == LangEN {
		return fmt.Sprintf("Connecting to %s", target)
	}
	return fmt.Sprintf("正在连接 %s", target)
}

func MsgScanning(target string) string {
	if Language == LangEN {
		return fmt.Sprintf("Scanning %s", target)
	}
	return fmt.Sprintf("正在扫描 %s", target)
}

func MsgProgress(current, total int) string {
	if Language == LangEN {
		return fmt.Sprintf("Progress: %d/%d", current, total)
	}
	return fmt.Sprintf("进度: %d/%d", current, total)
}

func MsgElapsed(duration string) string {
	if Language == LangEN {
		return fmt.Sprintf("Elapsed: %s", duration)
	}
	return fmt.Sprintf("耗时: %s", duration)
}

func MsgRetrying(count int) string {
	if Language == LangEN {
		return fmt.Sprintf("Retrying (%d)", count)
	}
	return fmt.Sprintf("重试中 (%d)", count)
}