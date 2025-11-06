//go:build plugin_systeminfo || !plugin_selective

package local

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// SystemInfoPlugin 系统信息收集插件 - Linus式简化版本
//
// 设计哲学：纯信息收集，无攻击性功能
// - 删除复杂的继承体系
// - 收集基本系统信息
// - 跨平台支持，运行时适配
type SystemInfoPlugin struct {
	plugins.BasePlugin
}

// NewSystemInfoPlugin 创建系统信息插件
func NewSystemInfoPlugin() *SystemInfoPlugin {
	return &SystemInfoPlugin{
		BasePlugin: plugins.NewBasePlugin("systeminfo"),
	}
}

// Scan 执行系统信息收集 - 直接、简单、有效
func (p *SystemInfoPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
	var output strings.Builder

	output.WriteString("=== 系统信息收集 ===\n")
	common.LogSuccess("开始系统信息收集")

	// 基本系统信息
	output.WriteString(fmt.Sprintf("操作系统: %s\n", runtime.GOOS))
	output.WriteString(fmt.Sprintf("架构: %s\n", runtime.GOARCH))
	output.WriteString(fmt.Sprintf("CPU核心数: %d\n", runtime.NumCPU()))

	common.LogInfo(fmt.Sprintf("操作系统: %s", runtime.GOOS))
	common.LogInfo(fmt.Sprintf("架构: %s", runtime.GOARCH))
	common.LogInfo(fmt.Sprintf("CPU核心数: %d", runtime.NumCPU()))

	// 主机名
	if hostname, err := os.Hostname(); err == nil {
		output.WriteString(fmt.Sprintf("主机名: %s\n", hostname))
		common.LogInfo(fmt.Sprintf("主机名: %s", hostname))
	}

	// 当前用户
	if currentUser, err := user.Current(); err == nil {
		output.WriteString(fmt.Sprintf("当前用户: %s\n", currentUser.Username))
		common.LogInfo(fmt.Sprintf("当前用户: %s", currentUser.Username))
		if currentUser.HomeDir != "" {
			output.WriteString(fmt.Sprintf("用户目录: %s\n", currentUser.HomeDir))
			common.LogInfo(fmt.Sprintf("用户目录: %s", currentUser.HomeDir))
		}
	}

	// 工作目录
	if workDir, err := os.Getwd(); err == nil {
		output.WriteString(fmt.Sprintf("工作目录: %s\n", workDir))
		common.LogInfo(fmt.Sprintf("工作目录: %s", workDir))
	}

	// 临时目录
	output.WriteString(fmt.Sprintf("临时目录: %s\n", os.TempDir()))
	common.LogInfo(fmt.Sprintf("临时目录: %s", os.TempDir()))

	// 环境变量关键信息
	if path := os.Getenv("PATH"); path != "" {
		pathCount := len(strings.Split(path, string(os.PathListSeparator)))
		output.WriteString(fmt.Sprintf("PATH变量条目: %d个\n", pathCount))
		common.LogInfo(fmt.Sprintf("PATH变量条目: %d个", pathCount))
	}

	// 平台特定信息
	platformInfo := p.getPlatformSpecificInfo()
	if platformInfo != "" {
		output.WriteString("\n=== 平台特定信息 ===\n")
		output.WriteString(platformInfo)
		// 输出平台特定信息到控制台
		p.logPlatformInfo()
	}

	return &ScanResult{
		Success: true,
		Output:  output.String(),
		Error:   nil,
	}
}

// getPlatformSpecificInfo 获取平台特定信息 - 运行时适配，不做预检查
func (p *SystemInfoPlugin) getPlatformSpecificInfo() string {
	var info strings.Builder

	switch runtime.GOOS {
	case "windows":
		// Windows版本信息
		if output, err := p.runCommand("cmd", "/c", "ver"); err == nil {
			info.WriteString(fmt.Sprintf("Windows版本: %s\n", strings.TrimSpace(output)))
		}

		// 域信息
		if output, err := p.runCommand("cmd", "/c", "echo %USERDOMAIN%"); err == nil {
			domain := strings.TrimSpace(output)
			if domain != "" && domain != "%USERDOMAIN%" {
				info.WriteString(fmt.Sprintf("用户域: %s\n", domain))
			}
		}

	case "linux", "darwin":
		// Unix系统信息
		if output, err := p.runCommand("uname", "-a"); err == nil {
			info.WriteString(fmt.Sprintf("系统内核: %s\n", strings.TrimSpace(output)))
		}

		// 发行版信息（Linux）
		if runtime.GOOS == "linux" {
			if output, err := p.runCommand("lsb_release", "-d"); err == nil {
				info.WriteString(fmt.Sprintf("发行版: %s\n", strings.TrimSpace(output)))
			} else if p.fileExists("/etc/os-release") {
				info.WriteString("发行版: /etc/os-release 存在\n")
			}
		}

		// whoami
		if output, err := p.runCommand("whoami"); err == nil {
			info.WriteString(fmt.Sprintf("当前用户(whoami): %s\n", strings.TrimSpace(output)))
		}
	}

	return info.String()
}

// runCommand 执行命令 - 简单包装，无复杂错误处理
func (p *SystemInfoPlugin) runCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	output, err := cmd.Output()
	return string(output), err
}

// fileExists 检查文件是否存在
func (p *SystemInfoPlugin) fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// logPlatformInfo 输出平台特定信息到控制台
func (p *SystemInfoPlugin) logPlatformInfo() {
	switch runtime.GOOS {
	case "windows":
		// Windows版本信息
		if output, err := p.runCommand("cmd", "/c", "ver"); err == nil {
			common.LogInfo(fmt.Sprintf("Windows版本: %s", strings.TrimSpace(output)))
		}

		// 域信息
		if output, err := p.runCommand("cmd", "/c", "echo %USERDOMAIN%"); err == nil {
			domain := strings.TrimSpace(output)
			if domain != "" && domain != "%USERDOMAIN%" {
				common.LogInfo(fmt.Sprintf("用户域: %s", domain))
			}
		}

	case "linux", "darwin":
		// Unix系统信息
		if output, err := p.runCommand("uname", "-a"); err == nil {
			common.LogInfo(fmt.Sprintf("系统内核: %s", strings.TrimSpace(output)))
		}

		// 发行版信息（Linux）
		if runtime.GOOS == "linux" {
			if output, err := p.runCommand("lsb_release", "-d"); err == nil {
				common.LogInfo(fmt.Sprintf("发行版: %s", strings.TrimSpace(output)))
			} else if p.fileExists("/etc/os-release") {
				common.LogInfo("发行版: /etc/os-release 存在")
			}
		}

		// whoami
		if output, err := p.runCommand("whoami"); err == nil {
			common.LogInfo(fmt.Sprintf("当前用户(whoami): %s", strings.TrimSpace(output)))
		}
	}
}

// 注册插件
func init() {
	RegisterLocalPlugin("systeminfo", func() Plugin {
		return NewSystemInfoPlugin()
	})
}
