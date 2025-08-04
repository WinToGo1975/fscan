package output

import (
	"sync"
	"time"
)

// OutputFormat 输出格式类型
type OutputFormat string

const (
	FormatTXT  OutputFormat = "txt"  // 文本格式
	FormatJSON OutputFormat = "json" // JSON格式
	FormatCSV  OutputFormat = "csv"  // CSV格式
)

// ResultType 定义结果类型
type ResultType string

const (
	TypeHost    ResultType = "HOST"    // 主机存活
	TypePort    ResultType = "PORT"    // 端口开放
	TypeService ResultType = "SERVICE" // 服务识别
	TypeVuln    ResultType = "VULN"    // 漏洞发现
	TypeInfo    ResultType = "INFO"    // 信息收集
	TypeBrute   ResultType = "BRUTE"   // 爆破结果
)

// ScanResult 扫描结果结构
type ScanResult struct {
	Time    time.Time              `json:"time"`    // 发现时间
	Type    ResultType             `json:"type"`    // 结果类型
	Target  string                 `json:"target"`  // 目标(IP/域名/URL)
	Status  string                 `json:"status"`  // 状态描述
	Details map[string]interface{} `json:"details"` // 详细信息
}

// OutputWriter 输出写入器接口
type OutputWriter interface {
	Write(result *ScanResult) error
	WriteHeader() error
	Flush() error
	Close() error
	GetFormat() OutputFormat
}

// OutputReader 输出读取器接口
type OutputReader interface {
	Read() ([]*ScanResult, error)
	ReadWithFilter(filter *ResultFilter) ([]*ScanResult, error)
	Close() error
}

// ResultFilter 结果过滤器
type ResultFilter struct {
	Types      []ResultType `json:"types"`       // 过滤的结果类型
	Targets    []string     `json:"targets"`     // 过滤的目标
	TimeRange  *TimeRange   `json:"time_range"`  // 时间范围
	Limit      int          `json:"limit"`       // 限制数量
	Offset     int          `json:"offset"`      // 偏移量
}

// TimeRange 时间范围
type TimeRange struct {
	Start time.Time `json:"start"` // 开始时间
	End   time.Time `json:"end"`   // 结束时间
}

// ManagerConfig 输出管理器配置
type ManagerConfig struct {
	OutputPath   string       `json:"output_path"`   // 输出路径
	Format       OutputFormat `json:"format"`        // 输出格式
	EnableBuffer bool         `json:"enable_buffer"` // 是否启用缓冲
	BufferSize   int          `json:"buffer_size"`   // 缓冲区大小
	AutoFlush    bool         `json:"auto_flush"`    // 是否自动刷新
	FlushInterval time.Duration `json:"flush_interval"` // 刷新间隔
}

// DefaultManagerConfig 默认管理器配置
func DefaultManagerConfig(outputPath string, format OutputFormat) *ManagerConfig {
	return &ManagerConfig{
		OutputPath:    outputPath,
		Format:        format,
		EnableBuffer:  true,
		BufferSize:    100,
		AutoFlush:     true,
		FlushInterval: 5 * time.Second,
	}
}

// Statistics 输出统计信息
type Statistics struct {
	mu           sync.RWMutex
	TotalResults int64            `json:"total_results"` // 总结果数
	TypeCounts   map[ResultType]int64 `json:"type_counts"`   // 各类型计数
	StartTime    time.Time        `json:"start_time"`    // 开始时间
	LastUpdate   time.Time        `json:"last_update"`   // 最后更新时间
}

// NewStatistics 创建新的统计信息
func NewStatistics() *Statistics {
	return &Statistics{
		TypeCounts: make(map[ResultType]int64),
		StartTime:  time.Now(),
		LastUpdate: time.Now(),
	}
}

// AddResult 添加结果统计
func (s *Statistics) AddResult(resultType ResultType) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TotalResults++
	s.TypeCounts[resultType]++
	s.LastUpdate = time.Now()
}

// GetTotalResults 获取总结果数
func (s *Statistics) GetTotalResults() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.TotalResults
}

// GetTypeCounts 获取类型计数
func (s *Statistics) GetTypeCounts() map[ResultType]int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	
	// 返回副本以避免并发问题
	counts := make(map[ResultType]int64)
	for k, v := range s.TypeCounts {
		counts[k] = v
	}
	return counts
}

// GetDuration 获取运行时长
func (s *Statistics) GetDuration() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.LastUpdate.Sub(s.StartTime)
}

// Reset 重置统计信息
func (s *Statistics) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TotalResults = 0
	s.TypeCounts = make(map[ResultType]int64)
	s.StartTime = time.Now()
	s.LastUpdate = time.Now()
}