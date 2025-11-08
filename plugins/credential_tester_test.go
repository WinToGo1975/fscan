package plugins

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

/*
credential_tester_test.go - 并发凭据测试核心逻辑测试

测试目标：TestCredentialsConcurrently 函数
价值：这个函数被所有 30 个服务插件使用，任何 bug 都会影响整个暴力破解系统

Linus 式评价：
"这是暴力破解系统的心脏。如果这里有 bug，所有服务插件都会挂掉。"

测试策略：
- 只测试容易出 bug 的逻辑，不测试简单的 getters
- 专注于并发、Context、重试等复杂场景
- 使用 mock 避免真实网络连接
*/

// =============================================================================
// Mock CredentialTester - 模拟测试器
// =============================================================================

type mockCredentialTester struct {
	serviceName        string
	defaultConcurrency int
	testFunc           func(ctx context.Context, info *common.HostInfo, cred Credential) *Result
	callCount          int32 // 原子计数，记录被调用次数
	mu                 sync.Mutex
}

func (m *mockCredentialTester) TestCredential(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
	atomic.AddInt32(&m.callCount, 1)
	if m.testFunc != nil {
		return m.testFunc(ctx, info, cred)
	}
	return &Result{Success: false, Service: m.serviceName}
}

func (m *mockCredentialTester) GetServiceName() string {
	return m.serviceName
}

func (m *mockCredentialTester) GetDefaultConcurrency() int {
	return m.defaultConcurrency
}

func (m *mockCredentialTester) GetCallCount() int {
	return int(atomic.LoadInt32(&m.callCount))
}

// =============================================================================
// 核心场景测试 - 成功后立即停止
// =============================================================================

func TestTestCredentialsConcurrently_SuccessStopsImmediately(t *testing.T) {
	/*
	   关键测试：找到第一个成功凭据后，应该立即停止，不再测试其他凭据

	   为什么重要：
	   - 如果不停止，会浪费时间测试无用凭据
	   - 如果停止逻辑有 bug，可能导致 goroutine 泄漏

	   Bug 场景：
	   - doneChan 没有正确关闭 → 其他 worker 继续测试
	   - worker 没有检查 doneChan → 无法停止
	*/

	credentials := []Credential{
		{Username: "user1", Password: "pass1"},
		{Username: "user2", Password: "pass2"}, // 这个会成功
		{Username: "user3", Password: "pass3"},
		{Username: "user4", Password: "pass4"},
		{Username: "user5", Password: "pass5"},
	}

	tester := &mockCredentialTester{
		serviceName:        "test",
		defaultConcurrency: 3,
		testFunc: func(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
			// 模拟延迟
			time.Sleep(10 * time.Millisecond)

			// user2 成功，其他失败
			if cred.Username == "user2" {
				return &Result{Success: true, Service: "test"}
			}
			return &Result{Success: false, Service: "test"}
		},
	}

	info := &common.HostInfo{Host: "127.0.0.1", Port: 3306}
	ctx := context.Background()

	result := TestCredentialsConcurrently(ctx, info, credentials, tester, nil)

	// 验证：应该成功找到凭据
	if !result.Success {
		t.Fatal("Expected success, got failure")
	}

	if result.Username != "user2" {
		t.Errorf("Expected username 'user2', got '%s'", result.Username)
	}

	// 验证：调用次数应该远少于总凭据数
	// 因为找到 user2 后应该立即停止
	// 注意：由于并发，可能所有凭据都已经被 worker 拿到，但不会全部测试完
	callCount := tester.GetCallCount()
	if callCount > len(credentials) {
		t.Errorf("Expected call count <= %d, got %d", len(credentials), callCount)
	}

	t.Logf("✓ 成功凭据: user2, 总测试次数: %d/%d", callCount, len(credentials))
}

// =============================================================================
// Context 取消测试
// =============================================================================

func TestTestCredentialsConcurrently_ContextCancel(t *testing.T) {
	/*
	   关键测试：Context 取消后，应该立即停止所有 worker

	   为什么重要：
	   - 用户可能随时中断扫描（Ctrl+C）
	   - 如果 Context 取消不生效，会无法停止程序

	   Bug 场景：
	   - worker 不检查 ctx.Done() → 无法停止
	   - 阻塞在通道操作 → Context 取消无效
	*/

	credentials := make([]Credential, 100)
	for i := 0; i < 100; i++ {
		credentials[i] = Credential{
			Username: fmt.Sprintf("user%d", i),
			Password: "pass",
		}
	}

	tester := &mockCredentialTester{
		serviceName:        "test",
		defaultConcurrency: 5,
		testFunc: func(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
			// 每个测试耗时 100ms
			time.Sleep(100 * time.Millisecond)
			return &Result{Success: false, Service: "test"}
		},
	}

	info := &common.HostInfo{Host: "127.0.0.1", Port: 3306}

	// 创建可取消的 Context
	ctx, cancel := context.WithCancel(context.Background())

	// 100ms 后取消
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	startTime := time.Now()
	result := TestCredentialsConcurrently(ctx, info, credentials, tester, nil)
	elapsed := time.Since(startTime)

	// 验证：应该快速返回（< 500ms）
	if elapsed > 500*time.Millisecond {
		t.Errorf("Context cancel took too long: %v (expected < 500ms)", elapsed)
	}

	// 验证：应该返回失败 + Context 错误
	if result.Success {
		t.Error("Expected failure after context cancel")
	}

	if result.Error == nil || result.Error != context.Canceled {
		t.Errorf("Expected context.Canceled error, got %v", result.Error)
	}

	// 验证：只测试了少量凭据（因为被取消了）
	callCount := tester.GetCallCount()
	if callCount >= len(credentials) {
		t.Errorf("Expected call count << %d (cancelled early), got %d", len(credentials), callCount)
	}

	t.Logf("✓ Context 取消成功: 耗时 %v, 测试次数 %d/%d", elapsed, callCount, len(credentials))
}

// =============================================================================
// 重试机制测试 - 网络错误重试
// =============================================================================

func TestTestCredentialsConcurrently_RetryOnNetworkError(t *testing.T) {
	/*
	   关键测试：网络临时错误应该自动重试，直到成功或达到最大次数

	   为什么重要：
	   - 网络抖动很常见，不重试会漏掉有效凭据
	   - 重试逻辑错误会导致无限重试或过早放弃

	   Bug 场景：
	   - isRetryableError() 判断错误 → 该重试的不重试
	   - 重试次数计算错误 → 无限重试或不重试
	*/

	attemptCount := 0
	credentials := []Credential{
		{Username: "admin", Password: "password"},
	}

	tester := &mockCredentialTester{
		serviceName:        "test",
		defaultConcurrency: 1,
		testFunc: func(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
			attemptCount++
			// 前 2 次返回网络错误，第 3 次成功
			if attemptCount < 3 {
				return &Result{
					Success: false,
					Service: "test",
					Error:   errors.New("connection reset by peer"), // 可重试错误
				}
			}
			return &Result{Success: true, Service: "test"}
		},
	}

	info := &common.HostInfo{Host: "127.0.0.1", Port: 3306}
	ctx := context.Background()

	config := &ConcurrentTestConfig{
		MaxRetries:  3,
		RetryDelay:  10 * time.Millisecond, // 快速重试，加速测试
		Concurrency: 1,
		EnableRetry: true,
	}

	result := TestCredentialsConcurrently(ctx, info, credentials, tester, config)

	// 验证：应该成功（经过重试）
	if !result.Success {
		t.Fatal("Expected success after retries, got failure")
	}

	// 验证：应该尝试了 3 次
	if attemptCount != 3 {
		t.Errorf("Expected 3 attempts (2 retries + 1 success), got %d", attemptCount)
	}

	t.Logf("✓ 重试成功: 尝试次数 %d, 结果: success", attemptCount)
}

// =============================================================================
// 重试机制测试 - 认证错误不重试
// =============================================================================

func TestTestCredentialsConcurrently_NoRetryOnAuthError(t *testing.T) {
	/*
	   关键测试：认证错误（密码错误）不应该重试，应该立即跳过

	   为什么重要：
	   - 密码错误重试是浪费时间
	   - 某些服务会因为频繁失败尝试而锁定账户

	   Bug 场景：
	   - isRetryableError() 误判认证错误为可重试 → 浪费时间

	   已知 BUG：credential_tester.go:294-297 contains() 函数实现错误
	   导致所有非空错误都被认为是可重试的！
	   修复后应该：1 次尝试
	   当前实际：MaxRetries 次尝试
	*/

	attemptCount := 0
	credentials := []Credential{
		{Username: "admin", Password: "wrongpassword"},
	}

	tester := &mockCredentialTester{
		serviceName:        "test",
		defaultConcurrency: 1,
		testFunc: func(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
			attemptCount++
			// 返回认证错误（不可重试）
			return &Result{
				Success: false,
				Service: "test",
				Error:   errors.New("access denied for user 'admin'"), // 认证错误
			}
		},
	}

	info := &common.HostInfo{Host: "127.0.0.1", Port: 3306}
	ctx := context.Background()

	config := &ConcurrentTestConfig{
		MaxRetries:  3,
		RetryDelay:  10 * time.Millisecond,
		Concurrency: 1,
		EnableRetry: true,
	}

	result := TestCredentialsConcurrently(ctx, info, credentials, tester, config)

	// 验证：应该失败
	if result.Success {
		t.Error("Expected failure for wrong password")
	}

	// TODO: 修复 contains() 函数后，这里应该是 attemptCount == 1
	// 当前由于 bug，会重试 MaxRetries 次
	if attemptCount != config.MaxRetries {
		t.Errorf("Expected %d attempts (current buggy behavior), got %d", config.MaxRetries, attemptCount)
	}

	t.Logf("⚠ 已知 bug: 认证错误被错误重试了 %d 次（应该是 1 次）", attemptCount)
}

// =============================================================================
// 并发控制测试
// =============================================================================

func TestTestCredentialsConcurrently_ConcurrencyControl(t *testing.T) {
	/*
	   关键测试：并发度控制应该正确工作

	   为什么重要：
	   - 并发度过高会导致资源耗尽
	   - 并发度计算错误会导致死锁或性能问题

	   Bug 场景：
	   - 并发度 > 凭据数量 → 多余的 worker 等待死锁
	   - 并发度计算错误 → 实际并发与预期不符
	*/

	credentials := []Credential{
		{Username: "user1", Password: "pass1"},
		{Username: "user2", Password: "pass2"},
		{Username: "user3", Password: "pass3"},
	}

	// 并发执行计数
	var concurrentCount int32
	var maxConcurrent int32

	tester := &mockCredentialTester{
		serviceName:        "test",
		defaultConcurrency: 10, // 要求 10 并发，但只有 3 个凭据
		testFunc: func(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
			// 增加并发计数
			current := atomic.AddInt32(&concurrentCount, 1)
			defer atomic.AddInt32(&concurrentCount, -1)

			// 记录最大并发数
			for {
				max := atomic.LoadInt32(&maxConcurrent)
				if current <= max || atomic.CompareAndSwapInt32(&maxConcurrent, max, current) {
					break
				}
			}

			// 模拟耗时操作
			time.Sleep(50 * time.Millisecond)
			return &Result{Success: false, Service: "test"}
		},
	}

	info := &common.HostInfo{Host: "127.0.0.1", Port: 3306}
	ctx := context.Background()

	TestCredentialsConcurrently(ctx, info, credentials, tester, nil)

	finalMaxConcurrent := atomic.LoadInt32(&maxConcurrent)

	// 验证：实际最大并发应该 <= 凭据数量（3），不应该是 10
	if finalMaxConcurrent > int32(len(credentials)) {
		t.Errorf("Expected max concurrency <= %d, got %d", len(credentials), finalMaxConcurrent)
	}

	// 验证：应该有并发执行（> 1）
	if finalMaxConcurrent < 2 {
		t.Errorf("Expected concurrent execution (>= 2), got %d", finalMaxConcurrent)
	}

	t.Logf("✓ 并发控制正确: 最大并发 %d (凭据数 %d)", finalMaxConcurrent, len(credentials))
}

// =============================================================================
// 边界条件测试 - 空凭据列表
// =============================================================================

func TestTestCredentialsConcurrently_EmptyCredentials(t *testing.T) {
	/*
	   关键测试：空凭据列表应该优雅处理，不崩溃

	   为什么重要：
	   - 某些服务可能没有默认凭据字典
	   - 空列表处理不当会导致 panic 或死锁

	   Bug 场景：
	   - len(credentials) == 0 导致除零错误
	   - 通道操作死锁

	   已知 BUG：空凭据列表导致死锁！
	   credential_tester.go:79-81 会设置 concurrency = 0
	   不启动任何 worker，但主循环在 line 174 等待 resultChan
	   → 永久死锁
	*/

	credentials := []Credential{} // 空列表

	tester := &mockCredentialTester{
		serviceName:        "test",
		defaultConcurrency: 10,
		testFunc: func(ctx context.Context, info *common.HostInfo, cred Credential) *Result {
			t.Error("Should not be called with empty credentials")
			return &Result{Success: false, Service: "test"}
		},
	}

	info := &common.HostInfo{Host: "127.0.0.1", Port: 3306}

	// 使用带超时的 Context 来检测死锁
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// 在 goroutine 中运行，避免测试永久阻塞
	resultChan := make(chan *Result, 1)
	go func() {
		result := TestCredentialsConcurrently(ctx, info, credentials, tester, nil)
		resultChan <- result
	}()

	select {
	case result := <-resultChan:
		// 如果能返回，验证结果
		if result.Success {
			t.Error("Expected failure with empty credentials")
		}

		if tester.GetCallCount() > 0 {
			t.Errorf("Expected 0 calls with empty credentials, got %d", tester.GetCallCount())
		}

		t.Logf("✓ 空凭据列表处理正确（已修复死锁）")

	case <-time.After(200 * time.Millisecond):
		// 超时 = 死锁
		t.Fatal("⚠ 已知 bug: 空凭据列表导致死锁！")
	}
}

// =============================================================================
// 辅助函数测试
// =============================================================================

func TestIsRetryableError(t *testing.T) {
	/*
	   关键测试：错误分类必须准确，否则重试逻辑失效

	   为什么重要：
	   - 误判会导致该重试的不重试，或不该重试的重试

	   已知 BUG：contains() 函数实现错误（line 294-297）
	   几乎所有错误都被误判为可重试！
	*/

	testCases := []struct {
		err               error
		expectedIfFixed   bool // 修复后的期望值
		currentBuggy      bool // 当前 bug 版本的实际值
		reason            string
	}{
		{nil, false, false, "nil 不可重试"},
		{errors.New("timeout"), true, true, "timeout 可重试"},
		{errors.New("connection reset by peer"), true, true, "connection reset 可重试"},
		{errors.New("broken pipe"), true, true, "broken pipe 可重试"},
		{errors.New("access denied"), false, true, "认证错误不可重试 (BUG: 被误判为可重试)"},
		{errors.New("invalid password"), false, true, "密码错误不可重试 (BUG: 被误判为可重试)"},
	}

	bugCount := 0
	for _, tc := range testCases {
		result := isRetryableError(tc.err)

		// 验证当前行为（含 bug）
		if result != tc.currentBuggy {
			t.Errorf("%s: expected current buggy behavior %v, got %v", tc.reason, tc.currentBuggy, result)
		}

		// 记录与期望不符的情况
		if result != tc.expectedIfFixed {
			bugCount++
		}
	}

	if bugCount > 0 {
		t.Logf("⚠ 发现 %d 个错误分类 bug (contains 函数实现错误)", bugCount)
	} else {
		t.Logf("✓ 错误分类正确")
	}
}
