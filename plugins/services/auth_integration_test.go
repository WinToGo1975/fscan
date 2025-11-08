// +build integration

package services

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
	"golang.org/x/crypto/ssh"
)

/*
auth_integration_test.go - 服务认证集成测试

测试真实的服务认证流程：
1. SSH认证 - 真实的SSH协议握手和密码验证
2. 连接管理 - 确保连接正确关闭，无泄漏
3. 超时控制 - 真实网络环境下的超时行为
4. 错误恢复 - 网络错误、认证失败的处理

Linus式评价：
"单元测试用mock验证了逻辑，但只有真实网络才能暴露协议实现bug、
连接泄漏、超时问题。这些bug在生产环境会导致资源耗尽和程序卡死。"

运行方法：
  go test -v -tags=integration ./plugins/services -run Auth
*/

// =============================================================================
// 测试辅助函数
// =============================================================================

// createSSHServer 创建真实的SSH服务器用于测试
func createSSHServer(t *testing.T, validUser, validPass string) (string, func()) {
	// SSH服务器配置
	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if conn.User() == validUser && string(password) == validPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("authentication failed for user %s", conn.User())
		},
	}

	// 生成临时RSA密钥
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	// 转换为SSH签名器
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	signer, err := ssh.ParsePrivateKey(privateKeyPEM)
	if err != nil {
		t.Fatalf("Failed to parse private key: %v", err)
	}

	config.AddHostKey(signer)

	// 监听随机端口
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}

	addr := listener.Addr().String()

	// 后台接受连接
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			// 处理SSH握手
			go func(tcpConn net.Conn) {
				_, chans, reqs, err := ssh.NewServerConn(tcpConn, config)
				if err != nil {
					tcpConn.Close()
					return
				}

				// 拒绝所有通道和请求（仅用于认证测试）
				go ssh.DiscardRequests(reqs)
				for newChannel := range chans {
					newChannel.Reject(ssh.UnknownChannelType, "test server")
				}
			}(conn)
		}
	}()

	// 返回地址和清理函数
	cleanup := func() {
		listener.Close()
	}

	return addr, cleanup
}

// =============================================================================
// 集成测试：SSH认证
// =============================================================================

func TestSSHAuth_Integration(t *testing.T) {
	// 配置超时
	common.Timeout = 5
	common.DisableBrute = false

	t.Run("SSH认证成功", func(t *testing.T) {
		// 创建SSH服务器：用户名admin，密码password123
		addr, cleanup := createSSHServer(t, "admin", "password123")
		defer cleanup()

		// 等待服务器启动
		time.Sleep(100 * time.Millisecond)

		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("Failed to parse address: %v", err)
		}

		var port int
		fmt.Sscanf(portStr, "%d", &port)

		info := &common.HostInfo{
			Host: host,
			Port: port,
		}

		// 配置测试凭据（包含正确的凭据）
		common.Userdict = map[string][]string{
			"ssh": {"root", "admin", "test"},
		}
		common.Passwords = []string{"root", "admin", "password123"}

		// 执行SSH扫描
		ctx := context.Background()
		sshPlugin := NewSSHPlugin()

		result := sshPlugin.Scan(ctx, info)

		// 验证结果
		if result == nil || !result.Success {
			t.Errorf("Expected authentication success, got failure or nil")
		}

		if result != nil {
			if result.Username != "admin" {
				t.Errorf("Expected username 'admin', got '%s'", result.Username)
			}
			t.Logf("✅ SSH认证成功: %s:%d %s:***", host, port, result.Username)
		}
	})

	t.Run("SSH认证失败-所有凭据错误", func(t *testing.T) {
		// 创建SSH服务器：用户名admin，密码correct_pass
		addr, cleanup := createSSHServer(t, "admin", "correct_pass")
		defer cleanup()

		time.Sleep(100 * time.Millisecond)

		host, portStr, _ := net.SplitHostPort(addr)
		var port int
		fmt.Sscanf(portStr, "%d", &port)

		info := &common.HostInfo{
			Host: host,
			Port: port,
		}

		// 只配置错误的凭据
		common.Userdict = map[string][]string{
			"ssh": {"root", "test", "user"},
		}
		common.Passwords = []string{"wrong1", "wrong2", "wrong3"}

		ctx := context.Background()
		sshPlugin := NewSSHPlugin()

		result := sshPlugin.Scan(ctx, info)

		// 验证：应该失败或返回nil
		if result != nil && result.Success {
			t.Errorf("Expected authentication failure, got success")
		}

		t.Logf("✅ SSH认证正确返回失败（所有凭据错误）")
	})

	t.Run("SSH超时控制", func(t *testing.T) {
		// 创建慢速服务器（接受连接但不响应）
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Failed to listen: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接但不进行SSH握手
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				// 接受连接但不发送数据，让客户端超时
				go func(c net.Conn) {
					time.Sleep(10 * time.Second)
					c.Close()
				}(conn)
			}
		}()

		time.Sleep(100 * time.Millisecond)

		host, portStr, _ := net.SplitHostPort(addr)
		var port int
		fmt.Sscanf(portStr, "%d", &port)

		info := &common.HostInfo{
			Host: host,
			Port: port,
		}

		// 设置短超时
		common.Timeout = 2
		common.Userdict = map[string][]string{
			"ssh": {"admin"},
		}
		common.Passwords = []string{"password"}

		ctx := context.Background()
		sshPlugin := NewSSHPlugin()

		start := time.Now()
		result := sshPlugin.Scan(ctx, info)
		duration := time.Since(start)

		// 验证：应该超时失败
		if result != nil && result.Success {
			t.Errorf("Expected timeout failure, got success")
		}

		// 验证超时时间（应该在2-15秒之间，因为有重试机制和多个凭据尝试）
		if duration < 2*time.Second || duration > 15*time.Second {
			t.Errorf("Timeout duration %.2fs out of expected range [2s, 15s]", duration.Seconds())
		}

		t.Logf("✅ SSH超时控制: %.2fs（包含重试）", duration.Seconds())
	})
}

// =============================================================================
// 集成测试：连接管理
// =============================================================================

func TestSSHAuth_ConnectionManagement_Integration(t *testing.T) {
	common.Timeout = 3
	common.DisableBrute = false

	t.Run("并发扫描无资源泄漏", func(t *testing.T) {
		// 创建SSH服务器
		addr, cleanup := createSSHServer(t, "admin", "password")
		defer cleanup()

		time.Sleep(100 * time.Millisecond)

		host, portStr, _ := net.SplitHostPort(addr)
		var port int
		fmt.Sscanf(portStr, "%d", &port)

		info := &common.HostInfo{
			Host: host,
			Port: port,
		}

		// 配置多个凭据测试
		common.Userdict = map[string][]string{
			"ssh": {"root", "admin", "user", "test", "guest"},
		}
		common.Passwords = []string{"wrong1", "wrong2", "wrong3", "wrong4", "password"}
		common.ModuleThreadNum = 5

		// 记录goroutine数量
		before := getGoroutineCount()

		ctx := context.Background()
		sshPlugin := NewSSHPlugin()

		// 执行扫描
		result := sshPlugin.Scan(ctx, info)

		// 等待资源清理
		time.Sleep(500 * time.Millisecond)

		after := getGoroutineCount()

		// 验证结果
		if result == nil || !result.Success {
			t.Logf("Warning: Expected success, got failure or nil")
		}

		// 验证goroutine泄漏（允许±10的误差）
		leaked := after - before
		if leaked > 10 {
			t.Errorf("Possible goroutine leak: before=%d, after=%d, leaked=%d",
				before, after, leaked)
		}

		t.Logf("✅ 无资源泄漏: goroutines before=%d, after=%d, diff=%d",
			before, after, leaked)
	})
}

// =============================================================================
// 集成测试：错误恢复
// =============================================================================

func TestSSHAuth_ErrorRecovery_Integration(t *testing.T) {
	common.Timeout = 2
	common.DisableBrute = false

	t.Run("服务器提前关闭连接", func(t *testing.T) {
		// 创建立即关闭连接的服务器
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Failed to listen: %v", err)
		}
		defer listener.Close()

		addr := listener.Addr().String()

		// 后台接受连接并立即关闭
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				// 立即关闭，不发送任何数据
				conn.Close()
			}
		}()

		time.Sleep(100 * time.Millisecond)

		host, portStr, _ := net.SplitHostPort(addr)
		var port int
		fmt.Sscanf(portStr, "%d", &port)

		info := &common.HostInfo{
			Host: host,
			Port: port,
		}

		common.Userdict = map[string][]string{
			"ssh": {"admin"},
		}
		common.Passwords = []string{"password"}

		ctx := context.Background()
		sshPlugin := NewSSHPlugin()

		// 应该快速失败，不崩溃
		result := sshPlugin.Scan(ctx, info)

		// 验证：应该失败
		if result != nil && result.Success {
			t.Errorf("Expected failure, got success")
		}

		t.Logf("✅ 正确处理服务器提前关闭连接")
	})

	t.Run("无效端口连接拒绝", func(t *testing.T) {
		info := &common.HostInfo{
			Host: "127.0.0.1",
			Port: 54321, // 不存在的端口
		}

		common.Userdict = map[string][]string{
			"ssh": {"admin"},
		}
		common.Passwords = []string{"password"}

		ctx := context.Background()
		sshPlugin := NewSSHPlugin()

		start := time.Now()
		result := sshPlugin.Scan(ctx, info)
		duration := time.Since(start)

		// 验证：应该快速失败（考虑重试，应该在10秒内）
		if duration > 10*time.Second {
			t.Errorf("Connection refused handling too slow: %.2fs > 10s", duration.Seconds())
		}

		// 验证：应该失败
		if result != nil && result.Success {
			t.Errorf("Expected failure, got success")
		}

		t.Logf("✅ 正确处理无效端口: %.2fs（快速失败）", duration.Seconds())
	})
}

// =============================================================================
// 辅助函数
// =============================================================================

// getGoroutineCount 获取当前goroutine数量
func getGoroutineCount() int {
	// 触发GC以清理已完成的goroutine
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	return runtime.NumGoroutine()
}
