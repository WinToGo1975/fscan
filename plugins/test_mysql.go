package plugins

import (
	"context"
	"fmt"
	"time"

	"github.com/shadow1ng/fscan/common"
)

// TestMySQLPlugin 测试新的MySQL插件实现
func TestMySQLPlugin() {
	fmt.Println("=== 测试简化的MySQL插件 ===")

	// 初始化必要的全局变量
	common.Timeout = 5
	common.DisableBrute = false
	common.Passwords = []string{"", "root", "123456", "admin", "password"}
	common.Userdict = map[string][]string{
		"mysql": {"root", "mysql", "admin"},
	}

	// 创建插件实例
	plugin := NewMySQLPlugin()

	fmt.Printf("插件名称: %s\n", plugin.GetName())
	fmt.Printf("支持端口: %v\n", plugin.GetPorts())

	// 测试用例1：本地不存在的MySQL服务（应该失败）
	fmt.Println("\n--- 测试1: 连接不存在的MySQL服务 ---")
	testHost := &common.HostInfo{
		Host:  "127.0.0.1",
		Ports: "3306",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result := plugin.Scan(ctx, testHost)
	fmt.Printf("扫描结果: Success=%v, Service=%s\n", result.Success, result.Service)
	if result.Error != nil {
		fmt.Printf("错误信息: %v\n", result.Error)
	}
	if result.Success {
		fmt.Printf("发现弱密码: %s/%s\n", result.Username, result.Password)
	}

	// 测试用例2：禁用暴力破解模式
	fmt.Println("\n--- 测试2: 禁用暴力破解模式 ---")
	common.DisableBrute = true

	result2 := plugin.Scan(ctx, testHost)
	fmt.Printf("服务识别结果: Success=%v, Service=%s\n", result2.Success, result2.Service)
	if result2.Banner != "" {
		fmt.Printf("服务Banner: %s\n", result2.Banner)
	}
	if result2.Error != nil {
		fmt.Printf("错误信息: %v\n", result2.Error)
	}

	fmt.Println("\n=== MySQL插件测试完成 ===")
}

// 如果直接运行这个文件，执行测试
func init() {
	// 注释掉自动测试，避免在导入时执行
	// TestMySQLPlugin()
}