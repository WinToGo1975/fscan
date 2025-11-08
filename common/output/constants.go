package output

import (
	"os"
)

// =============================================================================
// 输出格式常量
// =============================================================================

// Format 输出格式类型
type Format string

const (
	// FormatTXT 文本格式输出
	FormatTXT Format = "txt"
	// FormatJSON JSON格式输出
	FormatJSON Format = "json"
	// FormatCSV CSV格式输出
	FormatCSV Format = "csv"
)

// =============================================================================
// 结果类型常量
// =============================================================================

// ResultType 定义结果类型
type ResultType string

const (
	TypeHost    ResultType = "HOST"    // 主机存活
	TypePort    ResultType = "PORT"    // 端口开放
	TypeService ResultType = "SERVICE" // 服务识别
	TypeVuln    ResultType = "VULN"    // 漏洞发现
)

// =============================================================================
// 文件操作常量
// =============================================================================

const (
	// 文件操作权限
	DefaultFilePermissions = 0644
	DefaultDirPermissions  = 0755

	// 文件打开标志
	DefaultFileFlags = os.O_CREATE | os.O_WRONLY | os.O_APPEND

	// JSON格式化选项
	JSONIndentPrefix = ""
	JSONIndentString = "  "
)
