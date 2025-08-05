package Common

import "github.com/shadow1ng/fscan/Common/Core"

/*
Ports.go - 端口常量（向后兼容层）

此文件保持向后兼容，实际常量定义已迁移到Core/Constants.go
*/

// 向后兼容的端口常量 - 引用Core包中的定义
var (
	WebPorts  = Core.WebPorts  // Web服务端口组
	MainPorts = Core.MainPorts // 主要服务端口组
)
