//go:build windows

package core

import (
	// Windows特有系统功能插件
	_ "github.com/shadow1ng/fscan/plugins/local/avdetect"        // Windows 杀毒软件检测
	_ "github.com/shadow1ng/fscan/plugins/local/dcinfo"          // Windows 域控信息收集
	_ "github.com/shadow1ng/fscan/plugins/local/minidump"        // Windows 内存转储
	
	// Windows持久化插件
	_ "github.com/shadow1ng/fscan/plugins/local/winregistry"     // Windows 注册表持久化
	_ "github.com/shadow1ng/fscan/plugins/local/winstartup"      // Windows 启动文件夹持久化
	_ "github.com/shadow1ng/fscan/plugins/local/winschtask"      // Windows 计划任务持久化
	_ "github.com/shadow1ng/fscan/plugins/local/winservice"      // Windows 服务持久化
	_ "github.com/shadow1ng/fscan/plugins/local/winwmi"          // Windows WMI事件订阅持久化
)