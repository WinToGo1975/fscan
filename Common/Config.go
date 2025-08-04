package Common

/*
Config.go - 主配置文件 (已拆分为多个模块)

配置文件模块化组织:
- ConfigServiceDict.go - 服务认证字典和默认密码配置  
- ConfigPortMapping.go - 端口与探测器映射关系配置
- ConfigScanOptions.go - 扫描相关的各种配置和全局变量

为了减少单文件复杂度，将原本970行的Config.go拆分为多个模块文件。
所有配置文件都在Common包中，保持包的一致性和向后兼容性。

注意: 服务字典、端口映射等变量现在定义在对应的专门文件中。
*/

import (
	"github.com/schollz/progressbar/v3"
	"sync"
)

// 版本信息
var version = "2.0.2"

// =========================================================
// 输出配置 (保留在主配置文件中)
// =========================================================
var (
	Outputfile   string // 输出文件路径
	OutputFormat string // 输出格式
)

// 添加一个全局的进度条变量
var ProgressBar *progressbar.ProgressBar

// 添加一个全局互斥锁来控制输出
var OutputMutex sync.Mutex

// PocInfo POC详细信息结构
type PocInfo struct {
	Target  string
	PocName string
}

// GetVersion 获取版本信息
func GetVersion() string {
	return version
}