package common

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
)

/*
state.go - 运行时状态管理

可变状态，有明确的所有权和线程安全保护。
所有修改通过方法进行，原子操作保证并发安全。
*/

// =============================================================================
// State - 可变运行时状态
// =============================================================================

// State 扫描器运行时状态 - 线程安全
type State struct {
	// 计数器 - 原子操作
	packetCount            int64
	tcpPacketCount         int64
	tcpSuccessPacketCount  int64
	tcpFailedPacketCount   int64
	udpPacketCount         int64
	httpPacketCount        int64
	resourceExhaustedCount int64

	// 任务计数
	end int64
	num int64

	// 发包频率控制
	packetRateMutex        sync.Mutex
	packetRateStartTime    int64
	packetRateCurrentCount int64

	// 时间和进度
	startTime   time.Time
	progressBar interface{}

	// 输出互斥锁
	outputMutex sync.Mutex

	// ICMP 限速器
	icmpLimiter  *ratelimit.Bucket
	icmpInitOnce sync.Once
}

// NewState 创建新的状态对象
func NewState() *State {
	return &State{
		startTime: time.Now(),
	}
}

// =============================================================================
// 包计数器方法 - 原子操作
// =============================================================================

// IncrementPacketCount 增加总包计数
func (s *State) IncrementPacketCount() int64 {
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementTCPSuccessPacketCount 增加TCP成功连接包计数
func (s *State) IncrementTCPSuccessPacketCount() int64 {
	atomic.AddInt64(&s.tcpSuccessPacketCount, 1)
	atomic.AddInt64(&s.tcpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementTCPFailedPacketCount 增加TCP失败连接包计数
func (s *State) IncrementTCPFailedPacketCount() int64 {
	atomic.AddInt64(&s.tcpFailedPacketCount, 1)
	atomic.AddInt64(&s.tcpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementUDPPacketCount 增加UDP包计数
func (s *State) IncrementUDPPacketCount() int64 {
	atomic.AddInt64(&s.udpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementHTTPPacketCount 增加HTTP包计数
func (s *State) IncrementHTTPPacketCount() int64 {
	atomic.AddInt64(&s.httpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementResourceExhaustedCount 增加资源耗尽错误计数
func (s *State) IncrementResourceExhaustedCount() {
	atomic.AddInt64(&s.resourceExhaustedCount, 1)
}

// =============================================================================
// 获取计数器方法 - 原子操作
// =============================================================================

// GetPacketCount 获取总包计数
func (s *State) GetPacketCount() int64 {
	return atomic.LoadInt64(&s.packetCount)
}

// GetTCPPacketCount 获取TCP包计数
func (s *State) GetTCPPacketCount() int64 {
	return atomic.LoadInt64(&s.tcpPacketCount)
}

// GetTCPSuccessPacketCount 获取TCP成功连接包计数
func (s *State) GetTCPSuccessPacketCount() int64 {
	return atomic.LoadInt64(&s.tcpSuccessPacketCount)
}

// GetTCPFailedPacketCount 获取TCP失败连接包计数
func (s *State) GetTCPFailedPacketCount() int64 {
	return atomic.LoadInt64(&s.tcpFailedPacketCount)
}

// GetUDPPacketCount 获取UDP包计数
func (s *State) GetUDPPacketCount() int64 {
	return atomic.LoadInt64(&s.udpPacketCount)
}

// GetHTTPPacketCount 获取HTTP包计数
func (s *State) GetHTTPPacketCount() int64 {
	return atomic.LoadInt64(&s.httpPacketCount)
}

// GetResourceExhaustedCount 获取资源耗尽错误计数
func (s *State) GetResourceExhaustedCount() int64 {
	return atomic.LoadInt64(&s.resourceExhaustedCount)
}

// ResetPacketCounters 重置所有包计数器
func (s *State) ResetPacketCounters() {
	atomic.StoreInt64(&s.packetCount, 0)
	atomic.StoreInt64(&s.tcpPacketCount, 0)
	atomic.StoreInt64(&s.tcpSuccessPacketCount, 0)
	atomic.StoreInt64(&s.tcpFailedPacketCount, 0)
	atomic.StoreInt64(&s.udpPacketCount, 0)
	atomic.StoreInt64(&s.httpPacketCount, 0)
	atomic.StoreInt64(&s.resourceExhaustedCount, 0)
}

// =============================================================================
// 任务计数器方法
// =============================================================================

// GetEnd 获取结束计数
func (s *State) GetEnd() int64 {
	return atomic.LoadInt64(&s.end)
}

// GetNum 获取数量计数
func (s *State) GetNum() int64 {
	return atomic.LoadInt64(&s.num)
}

// IncrementEnd 增加结束计数
func (s *State) IncrementEnd() int64 {
	return atomic.AddInt64(&s.end, 1)
}

// IncrementNum 增加数量计数
func (s *State) IncrementNum() int64 {
	return atomic.AddInt64(&s.num, 1)
}

// SetEnd 设置结束计数
func (s *State) SetEnd(val int64) {
	atomic.StoreInt64(&s.end, val)
}

// SetNum 设置数量计数
func (s *State) SetNum(val int64) {
	atomic.StoreInt64(&s.num, val)
}

// =============================================================================
// 时间和进度方法
// =============================================================================

// GetStartTime 获取开始时间
func (s *State) GetStartTime() time.Time {
	return s.startTime
}

// GetProgressBar 获取进度条实例
func (s *State) GetProgressBar() interface{} {
	return s.progressBar
}

// SetProgressBar 设置进度条实例
func (s *State) SetProgressBar(bar interface{}) {
	s.progressBar = bar
}

// =============================================================================
// 输出互斥锁方法
// =============================================================================

// LockOutput 锁定输出
func (s *State) LockOutput() {
	s.outputMutex.Lock()
}

// UnlockOutput 解锁输出
func (s *State) UnlockOutput() {
	s.outputMutex.Unlock()
}

// GetOutputMutex 获取输出互斥锁指针
func (s *State) GetOutputMutex() *sync.Mutex {
	return &s.outputMutex
}

// =============================================================================
// ICMP 限速器方法
// =============================================================================

// GetICMPLimiter 获取 ICMP 令牌桶限速器（延迟初始化）
func (s *State) GetICMPLimiter(icmpRate float64) *ratelimit.Bucket {
	s.icmpInitOnce.Do(func() {
		const (
			maxRate    = 1.0 * 1024 * 1024 // 1MB/s 基准速率
			packetSize = 70                // ICMP 包平均大小
		)

		adjustedRate := maxRate * icmpRate
		packetsPerSecond := adjustedRate / float64(packetSize)

		bucketLimit := int64(packetsPerSecond)
		if bucketLimit < 1 {
			bucketLimit = 1
		}

		packetTime := time.Second / time.Duration(packetsPerSecond)

		s.icmpLimiter = ratelimit.NewBucketWithQuantum(
			packetTime,
			bucketLimit,
			int64(1),
		)
	})
	return s.icmpLimiter
}

// =============================================================================
// 同步方法已删除 - 不再需要与全局变量同步
// =============================================================================
