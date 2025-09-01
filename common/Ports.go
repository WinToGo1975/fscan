package common

import "github.com/shadow1ng/fscan/common/base"

/*
Ports.go - 端口常量（向后兼容层）

此文件保持向后兼容，实际常量定义已迁移到Core/Constants.go
*/

// 向后兼容的端口常量 - 引用base包中的定义
var (
	WebPorts     = base.WebPorts     // Web服务端口组
	MainPorts    = base.MainPorts    // 主要服务端口组
	DbPorts      = base.DbPorts      // 数据库端口组
	ServicePorts = base.ServicePorts // 服务端口组
	CommonPorts  = base.CommonPorts  // 常用端口组
	AllPorts     = base.AllPorts     // 全部端口
)
