package output

import (
	"os"
)

// =============================================================================
// 输出格式常量
// =============================================================================

// OutputFormat 输出格式类型
type OutputFormat string

const (
	FormatTXT  OutputFormat = "txt"  // 文本格式
	FormatJSON OutputFormat = "json" // JSON格式
	FormatCSV  OutputFormat = "csv"  // CSV格式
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
