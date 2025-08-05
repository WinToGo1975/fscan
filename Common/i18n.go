package Common

import "fmt"

// 语言常量
const (
	LangZH = "zh"
	LangEN = "en"
)

// 核心消息映射 - 只保留最关键的消息
var coreMessages = map[string]map[string]string{
	"scan_start": {
		LangZH: "开始扫描",
		LangEN: "Starting scan",
	},
	"scan_complete": {
		LangZH: "扫描完成",
		LangEN: "Scan completed",
	},
	"error_occurred": {
		LangZH: "错误: %v",
		LangEN: "Error: %v",
	},
	"target_found": {
		LangZH: "发现: %s",
		LangEN: "Found: %s",
	},
	"connection_failed": {
		LangZH: "连接失败",
		LangEN: "Connection failed",
	},
}

// GetText 简化的文本获取函数
func GetText(key string, args ...interface{}) string {
	lang := Language
	if lang == "" {
		lang = LangZH
	}
	
	if textMap, exists := coreMessages[key]; exists {
		if text, langExists := textMap[lang]; langExists {
			if len(args) > 0 {
				return fmt.Sprintf(text, args...)
			}
			return text
		}
	}
	return key // 找不到时返回key
}

// T 简化别名
func T(key string, args ...interface{}) string {
	return GetText(key, args...)
}

// SetLanguage 设置语言（保持兼容性）
func SetLanguage(lang string) {
	if lang == LangZH || lang == LangEN {
		Language = lang
	}
}