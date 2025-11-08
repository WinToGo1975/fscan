// +build integration

package core

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

/*
web_scanner_integration_test.go - Web扫描器集成测试

测试需要网络IO的部分：
1. DetectHTTPScheme - HTTP/HTTPS协议检测
2. IsWebService - 完整的Web服务检测流程
3. WebPortDetector - 端口检测器的实际网络行为

运行方法：
  go test -v -tags=integration ./core -run Integration

Linus式评价：
"集成测试测试真实的网络交互，确保各模块协同工作。
不需要复杂的Mock，用 httptest 就够了。"
*/

// =============================================================================
// 集成测试：HTTP/HTTPS 协议检测
// =============================================================================

// TestDetectHTTPScheme_Integration 测试真实的HTTP/HTTPS协议检测
func TestDetectHTTPScheme_Integration(t *testing.T) {
	// 设置全局配置
	common.WebTimeout = 5

	// 创建 HTTP 服务器
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("HTTP Server"))
	}))
	defer httpServer.Close()

	// 创建 HTTPS 服务器
	httpsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("HTTPS Server"))
	}))
	defer httpsServer.Close()

	// 解析端口
	_, httpPortStr, _ := net.SplitHostPort(httpServer.Listener.Addr().String())
	httpPort, _ := strconv.Atoi(httpPortStr)

	_, httpsPortStr, _ := net.SplitHostPort(httpsServer.Listener.Addr().String())
	httpsPort, _ := strconv.Atoi(httpsPortStr)

	t.Run("检测HTTP服务", func(t *testing.T) {
		scheme := DetectHTTPScheme("127.0.0.1", httpPort)
		if scheme != "http" {
			t.Errorf("期望检测为 'http'，实际为 '%s'", scheme)
		}
		t.Logf("✅ 成功检测 HTTP 服务: %s:%d → %s", "127.0.0.1", httpPort, scheme)
	})

	t.Run("检测HTTPS服务", func(t *testing.T) {
		scheme := DetectHTTPScheme("127.0.0.1", httpsPort)
		if scheme != "https" {
			t.Errorf("期望检测为 'https'，实际为 '%s'", scheme)
		}
		t.Logf("✅ 成功检测 HTTPS 服务: %s:%d → %s", "127.0.0.1", httpsPort, scheme)
	})

	t.Run("检测非Web端口", func(t *testing.T) {
		// 使用一个不存在的端口
		scheme := DetectHTTPScheme("127.0.0.1", 54321)
		if scheme != "" {
			t.Errorf("期望检测为空字符串，实际为 '%s'", scheme)
		}
		t.Logf("✅ 正确识别非 Web 服务")
	})
}

// =============================================================================
// 集成测试：Web 端口检测器
// =============================================================================

// TestWebPortDetector_Integration 测试真实的Web端口检测
func TestWebPortDetector_Integration(t *testing.T) {
	common.WebTimeout = 5
	detector := GetWebPortDetector()

	// 创建 HTTP 服务器
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestHTTPServer/1.0")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><title>Test Page</title></html>"))
	}))
	defer httpServer.Close()

	// 创建 HTTPS 服务器
	httpsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestHTTPSServer/1.0")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><title>Secure Page</title></html>"))
	}))
	defer httpsServer.Close()

	// 解析端口
	_, httpPortStr, _ := net.SplitHostPort(httpServer.Listener.Addr().String())
	httpPort, _ := strconv.Atoi(httpPortStr)

	_, httpsPortStr, _ := net.SplitHostPort(httpsServer.Listener.Addr().String())
	httpsPort, _ := strconv.Atoi(httpsPortStr)

	t.Run("检测HTTP端口", func(t *testing.T) {
		isWeb := detector.DetectHTTPServiceOnly("127.0.0.1", httpPort)
		if !isWeb {
			t.Error("期望检测为 Web 服务，但返回 false")
		}
		t.Logf("✅ 成功检测 HTTP 端口: %d", httpPort)
	})

	t.Run("检测HTTPS端口", func(t *testing.T) {
		isWeb := detector.DetectHTTPServiceOnly("127.0.0.1", httpsPort)
		if !isWeb {
			t.Error("期望检测为 Web 服务，但返回 false")
		}
		t.Logf("✅ 成功检测 HTTPS 端口: %d", httpsPort)
	})

	t.Run("缓存功能", func(t *testing.T) {
		// IsWebService 只检查缓存，不进行网络检测
		// 先清理可能的旧缓存
		key := fmt.Sprintf("%s:%d", "127.0.0.1", httpPort)
		webCacheMutex.Lock()
		delete(webServiceCache, key)
		webCacheMutex.Unlock()

		// 未标记时应返回 false
		isWeb := detector.IsWebService("127.0.0.1", httpPort)
		if isWeb {
			t.Error("期望未标记时返回 false")
		}

		// 标记为 Web 服务
		MarkAsWebService("127.0.0.1", httpPort, &ServiceInfo{Name: "http"})

		// 标记后应返回 true
		isWeb = detector.IsWebService("127.0.0.1", httpPort)
		if !isWeb {
			t.Error("期望标记后返回 true")
		}

		t.Logf("✅ 缓存功能测试通过")
	})
}

// =============================================================================
// 集成测试：不同 HTTP 状态码处理
// =============================================================================

// TestWebDetection_HTTPStatusCodes 测试各种HTTP状态码的处理
func TestWebDetection_HTTPStatusCodes_Integration(t *testing.T) {
	common.WebTimeout = 5
	detector := GetWebPortDetector()

	testCases := []struct {
		name       string
		statusCode int
		shouldPass bool // 是否应该被识别为Web服务
	}{
		{"200 OK", 200, true},
		{"301 重定向", 301, true},
		{"302 重定向", 302, true},
		{"401 未授权", 401, true},
		{"403 禁止访问", 403, true},
		{"404 未找到", 404, true},
		{"500 服务器错误", 500, true},
		{"502 网关错误", 502, true},
	}

	for _, tc := range testCases {
		tc := tc // 捕获循环变量
		t.Run(tc.name, func(t *testing.T) {
			// 创建返回特定状态码的服务器
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				w.Write([]byte(fmt.Sprintf("Status: %d", tc.statusCode)))
			}))
			defer server.Close()

			// 解析端口
			_, portStr, _ := net.SplitHostPort(server.Listener.Addr().String())
			port, _ := strconv.Atoi(portStr)

			// 检测
			isWeb := detector.DetectHTTPServiceOnly("127.0.0.1", port)

			if isWeb != tc.shouldPass {
				t.Errorf("状态码 %d: 期望 %v，实际 %v", tc.statusCode, tc.shouldPass, isWeb)
			} else {
				t.Logf("✅ 状态码 %d 处理正确", tc.statusCode)
			}
		})
	}
}

// =============================================================================
// 集成测试：错误处理和超时
// =============================================================================

// TestWebDetection_ErrorHandling 测试错误处理
func TestWebDetection_ErrorHandling_Integration(t *testing.T) {
	common.WebTimeout = 2 // 设置较短超时用于测试
	detector := GetWebPortDetector()

	t.Run("无法连接的端口", func(t *testing.T) {
		// 使用一个不存在的端口
		isWeb := detector.DetectHTTPServiceOnly("127.0.0.1", 54321)
		if isWeb {
			t.Error("期望返回 false（无法连接），但返回 true")
		}
		t.Logf("✅ 正确处理无法连接的端口")
	})

	t.Run("超时处理", func(t *testing.T) {
		// 创建一个慢速服务器
		slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 延迟超过超时时间
			time.Sleep(3 * time.Second)
			w.WriteHeader(http.StatusOK)
		}))
		defer slowServer.Close()

		_, portStr, _ := net.SplitHostPort(slowServer.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)

		start := time.Now()
		isWeb := detector.DetectHTTPServiceOnly("127.0.0.1", port)
		duration := time.Since(start)

		// 应该在超时时间附近返回
		if duration > 4*time.Second {
			t.Errorf("超时处理失败：耗时 %.2f 秒，期望 ~2 秒", duration.Seconds())
		}

		// 超时应该返回 false
		if isWeb {
			t.Error("超时应该返回 false")
		}

		t.Logf("✅ 超时处理正确: 耗时 %.2f 秒", duration.Seconds())
	})

	t.Run("无效主机", func(t *testing.T) {
		isWeb := detector.DetectHTTPServiceOnly("999.999.999.999", 80)
		if isWeb {
			t.Error("期望返回 false（无效主机），但返回 true")
		}
		t.Logf("✅ 正确处理无效主机")
	})
}

// =============================================================================
// 集成测试：并发安全性
// =============================================================================

// TestWebDetection_Concurrent 测试并发检测
func TestWebDetection_Concurrent_Integration(t *testing.T) {
	common.WebTimeout = 5
	detector := GetWebPortDetector()

	// 创建多个服务器
	servers := make([]*httptest.Server, 5)
	ports := make([]int, 5)

	for i := 0; i < 5; i++ {
		idx := i
		servers[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(fmt.Sprintf("Server %d", idx)))
		}))
		defer servers[i].Close()

		_, portStr, _ := net.SplitHostPort(servers[i].Listener.Addr().String())
		ports[i], _ = strconv.Atoi(portStr)
	}

	// 并发检测
	results := make(chan bool, 5)
	for i := 0; i < 5; i++ {
		go func(port int) {
			isWeb := detector.DetectHTTPServiceOnly("127.0.0.1", port)
			results <- isWeb
		}(ports[i])
	}

	// 收集结果
	successCount := 0
	for i := 0; i < 5; i++ {
		if <-results {
			successCount++
		}
	}

	if successCount != 5 {
		t.Errorf("并发检测失败：期望 5 个成功，实际 %d 个", successCount)
	} else {
		t.Logf("✅ 并发检测成功：5/5 通过")
	}
}

// =============================================================================
// 集成测试：真实场景模拟
// =============================================================================

// TestWebDetection_RealWorld 模拟真实扫描场景
func TestWebDetection_RealWorld_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过真实网络测试")
	}

	common.WebTimeout = 10
	detector := GetWebPortDetector()

	// 测试公开可访问的Web服务（使用稳定的测试域名）
	t.Run("公网HTTP服务", func(t *testing.T) {
		// example.com 是 IANA 维护的测试域名，永久可用
		isWeb := detector.DetectHTTPServiceOnly("example.com", 80)
		if !isWeb {
			t.Error("期望检测到 example.com:80 为 Web 服务")
		}
		t.Logf("✅ 成功检测公网 HTTP 服务")
	})
}
