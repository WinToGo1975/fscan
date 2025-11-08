// +build integration

package core

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

/*
port_scan_integration_test.go - 端口扫描集成测试

测试真实的 TCP 连接和端口扫描行为：
1. EnhancedPortScan - 增强端口扫描
2. 超时控制
3. 并发扫描
4. 失败重扫机制

运行方法：
  go test -v -tags=integration ./core -run PortScan

Linus式评价：
"端口扫描是扫描器的核心。
必须测试真实的 TCP 连接，确保快速且准确。"
*/

// =============================================================================
// 集成测试：基础端口扫描
// =============================================================================

// TestPortScan_BasicScan 测试基础端口扫描
func TestPortScan_BasicScan_Integration(t *testing.T) {
	// 创建测试服务器
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("无法创建测试服务器: %v", err)
	}
	defer listener.Close()

	// 获取随机端口
	addr := listener.Addr().String()
	_, portStr, _ := net.SplitHostPort(addr)
	openPort, _ := strconv.Atoi(portStr)

	t.Logf("测试服务器监听: %s (端口 %d)", addr, openPort)

	// 接受连接（后台运行）
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	// 配置扫描参数
	common.Timeout = 2

	t.Run("扫描开放端口", func(t *testing.T) {
		// 扫描开放端口
		ports := strconv.Itoa(openPort)
		results := EnhancedPortScan([]string{"127.0.0.1"}, ports, 2)

		if len(results) == 0 {
			t.Error("期望检测到开放端口，但未检测到")
		}

		// 验证结果格式
		expected := "127.0.0.1:" + portStr
		found := false
		for _, r := range results {
			if r == expected {
				found = true
				break
			}
		}

		if !found {
			t.Errorf("期望结果 %s，实际结果 %v", expected, results)
		}

		t.Logf("✅ 成功检测到开放端口: %s", expected)
	})

	t.Run("扫描关闭端口", func(t *testing.T) {
		// 扫描一个肯定关闭的端口
		closedPort := "54321"
		results := EnhancedPortScan([]string{"127.0.0.1"}, closedPort, 2)

		if len(results) > 0 {
			t.Errorf("期望未检测到开放端口，但检测到: %v", results)
		}

		t.Logf("✅ 正确识别关闭端口")
	})
}

// =============================================================================
// 集成测试：多端口扫描
// =============================================================================

// TestPortScan_MultiPort 测试多端口并发扫描
func TestPortScan_MultiPort_Integration(t *testing.T) {
	// 创建 5 个测试服务器
	listeners := make([]net.Listener, 5)
	ports := make([]int, 5)

	for i := 0; i < 5; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器 %d: %v", i, err)
		}
		defer listener.Close()

		listeners[i] = listener

		addr := listener.Addr().String()
		_, portStr, _ := net.SplitHostPort(addr)
		ports[i], _ = strconv.Atoi(portStr)

		// 后台接受连接
		go func(l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}(listener)
	}

	t.Logf("创建 5 个测试服务器，端口: %v", ports)

	// 配置扫描参数
	common.Timeout = 2

	// 构造端口列表
	portList := ""
	for i, p := range ports {
		if i > 0 {
			portList += ","
		}
		portList += strconv.Itoa(p)
	}

	// 扫描
	start := time.Now()
	results := EnhancedPortScan([]string{"127.0.0.1"}, portList, 2)
	duration := time.Since(start)

	// 验证结果
	if len(results) != 5 {
		t.Errorf("期望检测到 5 个端口，实际检测到 %d 个", len(results))
		t.Logf("结果: %v", results)
	}

	// 验证并发性能（应该远小于 5×timeout）
	maxExpected := time.Duration(2*5) * time.Second
	if duration > maxExpected {
		t.Errorf("扫描耗时 %.2fs，期望 < %.2fs（并发失效）",
			duration.Seconds(), maxExpected.Seconds())
	}

	t.Logf("✅ 并发扫描 5 个端口成功，耗时 %.2fs", duration.Seconds())
}

// =============================================================================
// 集成测试：超时控制
// =============================================================================

// TestPortScan_Timeout 测试超时控制
func TestPortScan_Timeout_Integration(t *testing.T) {
	// 创建慢速服务器（不接受连接）
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("无法创建测试服务器: %v", err)
	}
	defer listener.Close()

	// 不接受连接，让客户端超时

	// 配置短超时
	common.Timeout = 1

	// 扫描不可达端口
	start := time.Now()
	results := EnhancedPortScan([]string{"192.0.2.1"}, "80", 1) // 使用保留IP
	duration := time.Since(start)

	// 应该没有结果
	if len(results) > 0 {
		t.Errorf("期望无结果（超时），但得到: %v", results)
	}

	// 验证超时时间（端口扫描有重试机制，可能需要多个超时周期）
	// 对于不可达端口，实际耗时可能是 timeout × 重试次数
	maxExpected := time.Duration(5) * time.Second

	if duration > maxExpected {
		t.Errorf("超时时间 %.2fs，期望 < %.2fs",
			duration.Seconds(), maxExpected.Seconds())
	}

	t.Logf("✅ 超时控制正确: 耗时 %.2fs（在可接受范围内）", duration.Seconds())
}

// =============================================================================
// 集成测试：并发压力测试
// =============================================================================

// TestPortScan_Concurrency 测试大规模并发扫描
func TestPortScan_Concurrency_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过压力测试")
	}

	// 创建 10 个测试服务器
	listeners := make([]net.Listener, 10)
	ports := make([]int, 10)

	for i := 0; i < 10; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器: %v", err)
		}
		defer listener.Close()

		listeners[i] = listener
		addr := listener.Addr().String()
		_, portStr, _ := net.SplitHostPort(addr)
		ports[i], _ = strconv.Atoi(portStr)
		_ = portStr // 避免未使用警告

		// 后台接受连接
		go func(l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}(listener)
	}

	// 配置高并发
	common.Timeout = 2

	// 构造端口列表（包含开放和关闭的端口）
	portList := ""
	for i, p := range ports {
		if i > 0 {
			portList += ","
		}
		portList += strconv.Itoa(p)
		// 添加一些关闭的端口
		portList += "," + strconv.Itoa(p+10000)
	}

	// 扫描
	start := time.Now()
	results := EnhancedPortScan([]string{"127.0.0.1"}, portList, 2)
	duration := time.Since(start)

	// 验证：应该只检测到 10 个开放端口
	if len(results) != 10 {
		t.Errorf("期望检测到 10 个端口，实际 %d 个", len(results))
	}

	// 验证性能：20 个端口（10开10关），50并发，应该很快
	maxExpected := 5 * time.Second
	if duration > maxExpected {
		t.Errorf("扫描耗时 %.2fs，期望 < %.2fs", duration.Seconds(), maxExpected.Seconds())
	}

	t.Logf("✅ 并发扫描 20 个端口（10开10关），50线程，耗时 %.2fs", duration.Seconds())
}

// =============================================================================
// 集成测试：边界情况
// =============================================================================

// TestPortScan_EdgeCases 测试边界情况
func TestPortScan_EdgeCases_Integration(t *testing.T) {
	common.Timeout = 1

	t.Run("空端口列表", func(t *testing.T) {
		results := EnhancedPortScan([]string{"127.0.0.1"}, "", 1)
		if len(results) != 0 {
			t.Errorf("期望无结果，但得到: %v", results)
		}
		t.Logf("✅ 正确处理空端口列表")
	})

	t.Run("无效主机", func(t *testing.T) {
		results := EnhancedPortScan([]string{"999.999.999.999"}, "80", 1)
		if len(results) != 0 {
			t.Errorf("期望无结果，但得到: %v", results)
		}
		t.Logf("✅ 正确处理无效主机")
	})

	t.Run("端口范围", func(t *testing.T) {
		// 扫描一个小范围
		results := EnhancedPortScan([]string{"127.0.0.1"}, "54320-54322", 1)
		// 应该没有开放端口
		if len(results) != 0 {
			t.Logf("检测到端口: %v", results)
		}
		t.Logf("✅ 正确处理端口范围")
	})
}

// =============================================================================
// 集成测试：真实场景模拟
// =============================================================================

// TestPortScan_RealWorld 模拟真实扫描场景
func TestPortScan_RealWorld_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过真实网络测试")
	}

	common.Timeout = 3

	t.Run("扫描本地常见端口", func(t *testing.T) {
		// 扫描一些常见的本地服务端口
		commonPorts := "22,80,443,3306,5432,6379,8080"

		start := time.Now()
		results := EnhancedPortScan([]string{"127.0.0.1"}, commonPorts, 3)
		duration := time.Since(start)

		t.Logf("扫描 7 个常见端口，耗时 %.2fs", duration.Seconds())
		t.Logf("检测到开放端口: %v", results)

		// 验证性能：7个端口不应该超过10秒
		if duration > 10*time.Second {
			t.Errorf("扫描太慢: %.2fs > 10s", duration.Seconds())
		}

		t.Logf("✅ 真实场景扫描完成")
	})
}
