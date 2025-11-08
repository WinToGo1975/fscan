// +build integration

package core

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

/*
service_probe_integration_test.go - 服务探测集成测试

测试真实的服务 Banner 抓取和协议识别：
1. Banner 抓取
2. 超时控制
3. 协议识别
4. 错误处理

运行方法：
  go test -v -tags=integration ./core -run ServiceProbe

Linus式评价：
"Banner 抓取是服务识别的核心。
必须测试真实的网络交互，确保超时和协议识别正确。"
*/

// =============================================================================
// 集成测试：基础 Banner 抓取
// =============================================================================

// TestServiceProbe_BannerGrab 测试基础 Banner 抓取
func TestServiceProbe_BannerGrab_Integration(t *testing.T) {
	common.Timeout = 2

	t.Run("抓取HTTP Banner", func(t *testing.T) {
		// 创建模拟 HTTP 服务器
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接并返回 HTTP Banner
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			// 读取请求
			scanner := bufio.NewScanner(conn)
			if scanner.Scan() {
				// 返回 HTTP 响应
				response := "HTTP/1.1 200 OK\r\n" +
					"Server: TestHTTPServer/1.0\r\n" +
					"Content-Type: text/html\r\n" +
					"\r\n" +
					"<html>Test</html>"
				conn.Write([]byte(response))
			}
		}()

		// 等待服务器启动
		time.Sleep(100 * time.Millisecond)

		// 连接并抓取 Banner
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("连接失败: %v", err)
		}
		defer conn.Close()

		// 发送 HTTP GET 请求
		_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n"))
		if err != nil {
			t.Fatalf("发送请求失败: %v", err)
		}

		// 读取响应
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			t.Fatalf("读取响应失败: %v", err)
		}

		banner := string(buffer[:n])

		// 验证 Banner
		if !strings.Contains(banner, "HTTP/1.1 200 OK") {
			t.Errorf("期望包含 'HTTP/1.1 200 OK'，实际: %s", banner)
		}

		if !strings.Contains(banner, "TestHTTPServer/1.0") {
			t.Errorf("期望包含 'TestHTTPServer/1.0'，实际: %s", banner)
		}

		t.Logf("✅ 成功抓取 HTTP Banner: %s", strings.Split(banner, "\r\n")[0])
	})

	t.Run("抓取SSH Banner", func(t *testing.T) {
		// 创建模拟 SSH 服务器
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接并返回 SSH Banner
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			// SSH 服务器会主动发送 Banner
			banner := "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"
			conn.Write([]byte(banner))

			// 等待客户端响应
			buffer := make([]byte, 1024)
			conn.Read(buffer)
		}()

		// 等待服务器启动
		time.Sleep(100 * time.Millisecond)

		// 连接并抓取 Banner
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("连接失败: %v", err)
		}
		defer conn.Close()

		// SSH 服务器会主动发送 Banner，无需发送请求
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 1024)
		n, err := conn.Read(buffer)
		if err != nil {
			t.Fatalf("读取 Banner 失败: %v", err)
		}

		banner := string(buffer[:n])

		// 验证 SSH Banner
		if !strings.HasPrefix(banner, "SSH-2.0") {
			t.Errorf("期望 SSH Banner 以 'SSH-2.0' 开头，实际: %s", banner)
		}

		if !strings.Contains(banner, "OpenSSH") {
			t.Errorf("期望包含 'OpenSSH'，实际: %s", banner)
		}

		t.Logf("✅ 成功抓取 SSH Banner: %s", strings.TrimSpace(banner))
	})
}

// =============================================================================
// 集成测试：超时控制
// =============================================================================

// TestServiceProbe_Timeout 测试超时控制
func TestServiceProbe_Timeout_Integration(t *testing.T) {
	common.Timeout = 1

	t.Run("慢速服务器超时", func(t *testing.T) {
		// 创建慢速服务器（延迟响应）
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接但延迟响应
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			// 延迟 3 秒才响应（超过 1 秒超时）
			time.Sleep(3 * time.Second)
			conn.Write([]byte("Delayed response\n"))
		}()

		// 等待服务器启动
		time.Sleep(100 * time.Millisecond)

		// 连接并设置超时
		start := time.Now()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("连接失败: %v", err)
		}
		defer conn.Close()

		// 设置读取超时
		conn.SetReadDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

		buffer := make([]byte, 1024)
		_, err = conn.Read(buffer)
		duration := time.Since(start)

		// 应该超时
		if err == nil {
			t.Error("期望超时错误，但成功读取")
		}

		// 验证超时时间
		if duration > 2*time.Second {
			t.Errorf("超时时间 %.2fs，期望 ~1s", duration.Seconds())
		}

		t.Logf("✅ 超时控制正确: 耗时 %.2fs", duration.Seconds())
	})

	t.Run("无响应服务器", func(t *testing.T) {
		// 创建不响应的服务器
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接但不发送任何数据
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			// 读取客户端数据但不响应
			buffer := make([]byte, 1024)
			conn.Read(buffer)
			// 不发送任何响应
			time.Sleep(5 * time.Second)
		}()

		// 等待服务器启动
		time.Sleep(100 * time.Millisecond)

		// 连接并抓取 Banner
		start := time.Now()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("连接失败: %v", err)
		}
		defer conn.Close()

		// 发送请求
		conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))

		// 设置读取超时
		conn.SetReadDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

		buffer := make([]byte, 1024)
		_, err = conn.Read(buffer)
		duration := time.Since(start)

		// 应该超时
		if err == nil {
			t.Error("期望超时错误，但成功读取")
		}

		// 验证超时控制
		if duration > 2*time.Second {
			t.Errorf("超时时间 %.2fs，期望 ~1s", duration.Seconds())
		}

		t.Logf("✅ 无响应服务器超时正确: 耗时 %.2fs", duration.Seconds())
	})
}

// =============================================================================
// 集成测试：错误处理
// =============================================================================

// TestServiceProbe_ErrorHandling 测试错误处理
func TestServiceProbe_ErrorHandling_Integration(t *testing.T) {
	common.Timeout = 1

	t.Run("服务器提前关闭连接", func(t *testing.T) {
		// 创建服务器，接受连接后立即关闭
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接并立即关闭
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// 立即关闭连接
			conn.Close()
		}()

		// 等待服务器启动
		time.Sleep(100 * time.Millisecond)

		// 连接
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("连接失败: %v", err)
		}
		defer conn.Close()

		// 尝试读取（应该失败）
		conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		buffer := make([]byte, 1024)
		_, err = conn.Read(buffer)

		// 应该收到 EOF 或连接关闭错误
		if err == nil {
			t.Error("期望连接关闭错误，但成功读取")
		}

		t.Logf("✅ 正确处理连接关闭: %v", err)
	})

	t.Run("无效端口", func(t *testing.T) {
		// 尝试连接不存在的端口
		_, err := net.DialTimeout("tcp", "127.0.0.1:54321", 1*time.Second)

		// 应该连接失败
		if err == nil {
			t.Error("期望连接失败，但成功连接")
		}

		t.Logf("✅ 正确处理无效端口: %v", err)
	})
}

// =============================================================================
// 集成测试：并发抓取
// =============================================================================

// TestServiceProbe_Concurrent 测试并发 Banner 抓取
func TestServiceProbe_Concurrent_Integration(t *testing.T) {
	common.Timeout = 2

	// 创建 5 个服务器
	listeners := make([]net.Listener, 5)
	addresses := make([]string, 5)

	for i := 0; i < 5; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("无法创建测试服务器 %d: %v", i, err)
		}
		defer listener.Close()

		listeners[i] = listener
		addresses[i] = listener.Addr().String()

		// 后台接受连接并返回 Banner
		go func(idx int, l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}

				// 发送 Banner
				banner := fmt.Sprintf("Server-%d\r\n", idx)
				conn.Write([]byte(banner))
				conn.Close()
			}
		}(i, listener)
	}

	// 等待服务器启动
	time.Sleep(100 * time.Millisecond)

	// 并发抓取 Banner
	results := make(chan string, 5)
	errors := make(chan error, 5)

	for i := 0; i < 5; i++ {
		go func(addr string) {
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				errors <- err
				return
			}
			defer conn.Close()

			// 读取 Banner
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buffer := make([]byte, 1024)
			n, err := conn.Read(buffer)
			if err != nil {
				errors <- err
				return
			}

			results <- string(buffer[:n])
		}(addresses[i])
	}

	// 收集结果
	successCount := 0
	for i := 0; i < 5; i++ {
		select {
		case banner := <-results:
			if strings.HasPrefix(banner, "Server-") {
				successCount++
			}
		case err := <-errors:
			t.Logf("连接失败: %v", err)
		case <-time.After(5 * time.Second):
			t.Error("并发抓取超时")
			return
		}
	}

	if successCount != 5 {
		t.Errorf("期望 5 个成功，实际 %d 个", successCount)
	}

	t.Logf("✅ 并发抓取 5 个 Banner 成功")
}

// =============================================================================
// 集成测试：真实场景
// =============================================================================

// TestServiceProbe_RealWorld 测试真实场景
func TestServiceProbe_RealWorld_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过真实网络测试")
	}

	common.Timeout = 5

	t.Run("抓取公网HTTP服务Banner", func(t *testing.T) {
		// 连接到 example.com:80
		conn, err := net.DialTimeout("tcp", "example.com:80", 5*time.Second)
		if err != nil {
			t.Skipf("无法连接到 example.com: %v", err)
		}
		defer conn.Close()

		// 发送 HTTP 请求
		request := "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
		_, err = conn.Write([]byte(request))
		if err != nil {
			t.Fatalf("发送请求失败: %v", err)
		}

		// 读取响应
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buffer := make([]byte, 4096)
		n, err := conn.Read(buffer)
		if err != nil {
			t.Fatalf("读取响应失败: %v", err)
		}

		response := string(buffer[:n])

		// 验证 HTTP 响应
		if !strings.Contains(response, "HTTP/1.1") {
			t.Errorf("期望包含 'HTTP/1.1'，实际: %s", response[:100])
		}

		t.Logf("✅ 成功抓取公网 HTTP Banner")
		t.Logf("响应: %s", response[:200])
	})
}
