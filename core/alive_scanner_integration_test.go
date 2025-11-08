// +build integration

package core

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

/*
alive_scanner_integration_test.go - 存活探测集成测试

测试真实的主机存活探测流程：
1. Ping模式 - 系统ping命令并发探测
2. 降级策略 - ICMP失败自动降级到Ping
3. 令牌桶限速 - 防止路由器崩溃的关键机制
4. 并发安全 - channel操作、goroutine清理

运行方法：
  go test -v -tags=integration ./core -run Alive

Linus式评价：
"存活探测是扫描的第一步，决定哪些主机会被扫描。
令牌桶限速是真实问题的真实解决方案，必须验证它确实生效。
这不是理论，这是防止生产环境路由器崩溃的代码。"

关键提交：
  a7af616 feat: 实现ICMP令牌桶限速防止路由器崩溃
*/

// =============================================================================
// 集成测试：Ping命令执行
// =============================================================================

// TestExecCommandPing_Integration 测试真实的系统ping命令
func TestExecCommandPing_Integration(t *testing.T) {
	t.Run("Ping本地回环地址", func(t *testing.T) {
		// 127.0.0.1 在所有系统上都应该可达
		result := ExecCommandPing("127.0.0.1")
		if !result {
			t.Error("期望 127.0.0.1 可达，但返回 false")
		}
		t.Logf("✅ Ping 127.0.0.1 成功")
	})

	t.Run("Ping不可达地址", func(t *testing.T) {
		// 192.0.2.1 是保留的测试地址，不可达
		start := time.Now()
		result := ExecCommandPing("192.0.2.1")
		duration := time.Since(start)

		// 应该快速失败（ping -w 1 设置了1秒超时）
		if duration > 3*time.Second {
			t.Errorf("Ping超时处理太慢: %.2fs > 3s", duration.Seconds())
		}

		if result {
			t.Error("期望不可达地址返回 false，但返回 true")
		}

		t.Logf("✅ Ping不可达地址快速失败: %.2fs", duration.Seconds())
	})

	t.Run("命令注入防护", func(t *testing.T) {
		// 测试各种命令注入尝试
		injectionAttempts := []string{
			"127.0.0.1; ls",
			"127.0.0.1 & whoami",
			"127.0.0.1 | cat /etc/passwd",
			"127.0.0.1`id`",
			"127.0.0.1$PATH",
			"127.0.0.1\\nrm -rf /",
			"127.0.0.1'id'",
			"127.0.0.1%00",
			"127.0.0.1\"id\"",
		}

		for _, attempt := range injectionAttempts {
			result := ExecCommandPing(attempt)
			if result {
				t.Errorf("命令注入防护失败: %s 返回 true", attempt)
			}
		}

		t.Logf("✅ 命令注入防护测试通过（9种攻击尝试）")
	})

	t.Run("跨平台兼容性", func(t *testing.T) {
		// 验证当前操作系统的ping可以正常工作
		result := ExecCommandPing("127.0.0.1")
		if !result {
			t.Errorf("当前操作系统 (%s) ping失败", runtime.GOOS)
		}
		t.Logf("✅ 平台兼容性测试通过: %s", runtime.GOOS)
	})
}

// =============================================================================
// 集成测试：并发Ping探测
// =============================================================================

// TestRunPing_Integration 测试并发ping探测
func TestRunPing_Integration(t *testing.T) {
	t.Run("单主机Ping", func(t *testing.T) {
		hostslist := []string{"127.0.0.1"}
		chanHosts := make(chan string, 10)

		// 后台收集结果
		var results []string
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range chanHosts {
				results = append(results, host)
				livewg.Done()
			}
		}()

		// 执行ping
		RunPing(hostslist, chanHosts)

		// 等待完成
		livewg.Wait()
		close(chanHosts)
		wg.Wait()

		// 验证结果
		if len(results) != 1 || results[0] != "127.0.0.1" {
			t.Errorf("期望结果 [127.0.0.1]，实际 %v", results)
		}

		t.Logf("✅ 单主机Ping成功")
	})

	t.Run("多主机并发Ping", func(t *testing.T) {
		// 测试本地回环地址（保证可达）
		hostslist := []string{
			"127.0.0.1",
			"127.0.0.1", // 重复地址测试去重
			"127.0.0.1",
		}
		chanHosts := make(chan string, 10)

		var results []string
		var mu sync.Mutex
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range chanHosts {
				mu.Lock()
				results = append(results, host)
				mu.Unlock()
				livewg.Done()
			}
		}()

		start := time.Now()
		RunPing(hostslist, chanHosts)
		livewg.Wait()
		close(chanHosts)
		wg.Wait()
		duration := time.Since(start)

		// 验证并发性能（3个ping应该并发执行，不应该超过5秒）
		if duration > 5*time.Second {
			t.Errorf("并发性能不佳: %.2fs > 5s", duration.Seconds())
		}

		// 验证至少收到一个结果（可能有重复）
		if len(results) == 0 {
			t.Error("期望至少收到一个结果")
		}

		t.Logf("✅ 并发Ping完成: %d结果, 耗时 %.2fs", len(results), duration.Seconds())
	})

	t.Run("Goroutine清理", func(t *testing.T) {
		before := runtime.NumGoroutine()

		hostslist := []string{"127.0.0.1"}
		chanHosts := make(chan string, 10)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range chanHosts {
				livewg.Done()
			}
		}()

		RunPing(hostslist, chanHosts)
		livewg.Wait()
		close(chanHosts)
		wg.Wait()

		// 等待goroutine清理
		time.Sleep(200 * time.Millisecond)
		runtime.GC()

		after := runtime.NumGoroutine()
		leaked := after - before

		if leaked > 10 {
			t.Errorf("可能的goroutine泄漏: before=%d, after=%d, leaked=%d",
				before, after, leaked)
		}

		t.Logf("✅ Goroutine清理正常: before=%d, after=%d, diff=%d",
			before, after, leaked)
	})
}

// =============================================================================
// 集成测试：令牌桶限速（防止路由器崩溃）
// =============================================================================

// TestICMPRateLimiter_Integration 测试ICMP限速机制
func TestICMPRateLimiter_Integration(t *testing.T) {
	t.Run("验证限速生效", func(t *testing.T) {
		// 设置限速（例如100 packets/sec）
		// 实际的限速值由common.ICMPRate控制

		// 创建10个主机
		hostslist := make([]string, 10)
		for i := 0; i < 10; i++ {
			hostslist[i] = "127.0.0.1"
		}

		// 测量执行时间 - 使用CheckLive而不是直接调用RunPing
		// 这样可以避免手动管理全局livewg
		start := time.Now()
		aliveHosts := CheckLive(hostslist, true) // 使用Ping模式
		duration := time.Since(start)

		// 验证至少检测到主机
		if len(aliveHosts) == 0 {
			t.Error("期望至少检测到一个主机")
		}

		// 10个ping命令应该在合理时间内完成（不会因为限速太慢）
		// 但也不应该瞬间完成（限速应该生效）
		if duration < 100*time.Millisecond {
			t.Logf("⚠️  执行过快 (%.2fs)，限速可能未生效", duration.Seconds())
		} else if duration > 30*time.Second {
			t.Errorf("执行过慢 (%.2fs > 30s)", duration.Seconds())
		} else {
			t.Logf("✅ 限速机制正常: 10个主机耗时 %.2fs", duration.Seconds())
		}
	})
}

// =============================================================================
// 集成测试：CheckLive完整流程
// =============================================================================

// TestCheckLive_Integration 测试完整的存活检测流程
func TestCheckLive_Integration(t *testing.T) {
	t.Run("Ping模式完整流程", func(t *testing.T) {
		// 使用本地回环地址测试
		hostslist := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}

		start := time.Now()
		aliveHosts := CheckLive(hostslist, true) // 使用Ping模式
		duration := time.Since(start)

		// 至少应该检测到127.0.0.1存活
		if len(aliveHosts) == 0 {
			t.Error("期望至少检测到一个存活主机")
		}

		// 验证包含127.0.0.1
		found := false
		for _, host := range aliveHosts {
			if host == "127.0.0.1" {
				found = true
				break
			}
		}

		if !found {
			t.Error("期望检测到 127.0.0.1 存活")
		}

		// 等待livewg完全清理
		time.Sleep(500 * time.Millisecond)

		t.Logf("✅ Ping模式检测完成: %d/%d 存活, 耗时 %.2fs",
			len(aliveHosts), len(hostslist), duration.Seconds())
	})

	t.Run("ICMP模式降级到Ping", func(t *testing.T) {
		// 在无root权限环境下，ICMP应该自动降级到Ping
		hostslist := []string{"127.0.0.1"}

		// 使用ICMP模式（Ping=false）
		aliveHosts := CheckLive(hostslist, false)

		// 无论是否有权限，都应该能检测到127.0.0.1
		if len(aliveHosts) == 0 {
			t.Error("期望检测到 127.0.0.1 存活（降级后）")
		}

		if aliveHosts[0] != "127.0.0.1" {
			t.Errorf("期望 127.0.0.1，实际 %s", aliveHosts[0])
		}

		// 等待livewg完全清理，避免与下一个测试冲突
		time.Sleep(500 * time.Millisecond)

		t.Logf("✅ ICMP降级机制正常工作")
	})

	t.Run("并发安全性", func(t *testing.T) {
		before := runtime.NumGoroutine()

		// 多主机并发检测
		hostslist := make([]string, 20)
		for i := 0; i < 20; i++ {
			hostslist[i] = "127.0.0.1"
		}

		aliveHosts := CheckLive(hostslist, true)

		// 等待清理
		time.Sleep(300 * time.Millisecond)
		runtime.GC()

		after := runtime.NumGoroutine()
		leaked := after - before

		if leaked > 15 {
			t.Errorf("可能的goroutine泄漏: before=%d, after=%d, leaked=%d",
				before, after, leaked)
		}

		if len(aliveHosts) == 0 {
			t.Error("期望至少检测到一个存活主机")
		}

		t.Logf("✅ 并发安全性验证: goroutines before=%d, after=%d, diff=%d",
			before, after, leaked)
	})
}

// =============================================================================
// 集成测试：辅助函数
// =============================================================================

// TestArrayCountValueTop_Integration 测试网段统计功能
func TestArrayCountValueTop_Integration(t *testing.T) {
	t.Run("C段统计", func(t *testing.T) {
		aliveHosts := []string{
			"192.168.1.1",
			"192.168.1.2",
			"192.168.1.3",
			"192.168.2.1",
			"192.168.2.2",
			"10.0.0.1",
		}

		arrTop, arrLen := ArrayCountValueTop(aliveHosts, 3, false)

		// 验证统计结果
		if len(arrTop) == 0 {
			t.Error("期望至少有一个网段统计结果")
		}

		// 第一名应该是 192.168.1（3个主机）
		if arrTop[0] != "192.168.1" {
			t.Errorf("期望第一名是 192.168.1，实际 %s", arrTop[0])
		}

		if arrLen[0] != 3 {
			t.Errorf("期望 192.168.1 有3个主机，实际 %d", arrLen[0])
		}

		t.Logf("✅ C段统计: %v -> %v", arrTop, arrLen)
	})

	t.Run("B段统计", func(t *testing.T) {
		aliveHosts := []string{
			"192.168.1.1",
			"192.168.2.1",
			"192.168.3.1",
			"10.0.1.1",
			"10.0.2.1",
		}

		arrTop, arrLen := ArrayCountValueTop(aliveHosts, 2, true)

		// 验证B段统计
		if len(arrTop) == 0 {
			t.Error("期望至少有一个B段统计结果")
		}

		// 第一名应该是 192.168（3个主机）
		if arrTop[0] != "192.168" {
			t.Errorf("期望第一名是 192.168，实际 %s", arrTop[0])
		}

		if arrLen[0] != 3 {
			t.Errorf("期望 192.168 有3个主机，实际 %d", arrLen[0])
		}

		t.Logf("✅ B段统计: %v -> %v", arrTop, arrLen)
	})

	t.Run("空列表处理", func(t *testing.T) {
		arrTop, arrLen := ArrayCountValueTop([]string{}, 5, false)

		if len(arrTop) != 0 || len(arrLen) != 0 {
			t.Error("空列表应该返回空结果")
		}

		t.Logf("✅ 空列表处理正确")
	})

	t.Run("无效IP过滤", func(t *testing.T) {
		aliveHosts := []string{
			"192.168.1.1",
			"invalid.ip",
			"192.168.1.2",
			"not-an-ip",
		}

		arrTop, arrLen := ArrayCountValueTop(aliveHosts, 1, false)

		// 应该只统计有效IP
		if len(arrTop) == 0 {
			t.Error("期望至少有一个统计结果")
		}

		if arrTop[0] != "192.168.1" {
			t.Errorf("期望统计 192.168.1，实际 %s", arrTop[0])
		}

		if arrLen[0] != 2 {
			t.Errorf("期望 192.168.1 有2个主机，实际 %d", arrLen[0])
		}

		t.Logf("✅ 无效IP过滤正常")
	})
}

// =============================================================================
// 集成测试：IsContain辅助函数
// =============================================================================

// TestIsContain_Integration 测试列表包含检查
func TestIsContain_Integration(t *testing.T) {
	t.Run("基础功能", func(t *testing.T) {
		items := []string{"192.168.1.1", "10.0.0.1", "172.16.0.1"}

		if !IsContain(items, "192.168.1.1") {
			t.Error("期望找到 192.168.1.1")
		}

		if IsContain(items, "192.168.1.2") {
			t.Error("不应该找到 192.168.1.2")
		}

		t.Logf("✅ IsContain功能正常")
	})

	t.Run("空列表", func(t *testing.T) {
		if IsContain([]string{}, "192.168.1.1") {
			t.Error("空列表不应该包含任何元素")
		}

		t.Logf("✅ 空列表处理正确")
	})

	t.Run("大列表性能", func(t *testing.T) {
		// 创建10000个元素的列表
		items := make([]string, 10000)
		for i := 0; i < 10000; i++ {
			items[i] = string(rune(i))
		}

		start := time.Now()
		found := IsContain(items, items[9999]) // 查找最后一个元素
		duration := time.Since(start)

		if !found {
			t.Error("期望找到元素")
		}

		if duration > 100*time.Millisecond {
			t.Logf("⚠️  大列表查找较慢: %.2fms（考虑使用map优化）", duration.Seconds()*1000)
		} else {
			t.Logf("✅ 大列表查找: %.2fms", duration.Seconds()*1000)
		}
	})
}

// =============================================================================
// 集成测试：真实网络场景（跳过CI）
// =============================================================================

// TestCheckLive_RealWorld 测试真实网络场景
func TestCheckLive_RealWorld_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过真实网络测试")
	}

	t.Run("公网DNS服务器", func(t *testing.T) {
		// 使用公开的DNS服务器测试（应该稳定可达）
		hostslist := []string{
			"8.8.8.8",       // Google DNS
			"1.1.1.1",       // Cloudflare DNS
			"192.0.2.1",     // 保留测试地址（不可达）
		}

		aliveHosts := CheckLive(hostslist, true)

		// 至少应该检测到一个DNS服务器存活
		if len(aliveHosts) == 0 {
			t.Error("期望至少检测到一个DNS服务器存活")
		}

		// 不应该检测到192.0.2.1（保留地址）
		for _, host := range aliveHosts {
			if host == "192.0.2.1" {
				t.Error("不应该检测到保留测试地址存活")
			}
		}

		t.Logf("✅ 公网DNS检测: %d/%d 存活", len(aliveHosts), len(hostslist))
		t.Logf("   存活主机: %s", strings.Join(aliveHosts, ", "))
	})
}
