package logging

import (
	"sync"
	"time"
)


// LogEntry 定义单条日志的结构
type LogEntry struct {
	Level     LogLevel              `json:"level"`     // 日志级别
	Time      time.Time             `json:"time"`      // 日志时间
	Content   string                `json:"content"`   // 日志内容
	Source    string                `json:"source"`    // 日志来源
	Metadata  map[string]interface{} `json:"metadata"` // 附加元数据
}

// LogFormatter 日志格式化器接口
type LogFormatter interface {
	Format(entry *LogEntry) string
	SetStartTime(startTime time.Time)
}

// LogHandler 日志处理器接口
type LogHandler interface {
	Handle(entry *LogEntry)
	SetEnabled(enabled bool)
	IsEnabled() bool
}

// LoggerConfig 日志器配置
type LoggerConfig struct {
	Level         LogLevel              `json:"level"`          // 日志级别
	EnableColor   bool                  `json:"enable_color"`   // 是否启用彩色输出
	SlowOutput    bool                  `json:"slow_output"`    // 是否启用慢速输出
	ShowProgress  bool                  `json:"show_progress"`  // 是否显示进度条
	StartTime     time.Time             `json:"start_time"`     // 开始时间
	LevelColors   map[LogLevel]interface{} `json:"-"` // 级别颜色映射
}

// DefaultLoggerConfig 默认日志器配置
func DefaultLoggerConfig() *LoggerConfig {
	return &LoggerConfig{
		Level:       DefaultLevel,
		EnableColor: DefaultEnableColor,
		SlowOutput:  DefaultSlowOutput,
		ShowProgress: DefaultShowProgress,
		StartTime:   time.Now(),
		LevelColors: convertColorMap(GetDefaultLevelColors()),
	}
}

// convertColorMap 将color.Attribute映射转换为interface{}映射
func convertColorMap(colorMap map[LogLevel]interface{}) map[LogLevel]interface{} {
	result := make(map[LogLevel]interface{})
	for k, v := range colorMap {
		result[k] = v
	}
	return result
}

// ScanStatus 扫描状态管理器
type ScanStatus struct {
	mu          sync.RWMutex // 读写互斥锁
	total       int64        // 总任务数
	completed   int64        // 已完成任务数
	lastSuccess time.Time    // 最近一次成功的时间
	lastError   time.Time    // 最近一次错误的时间
}

// NewScanStatus 创建新的扫描状态管理器
func NewScanStatus() *ScanStatus {
	now := time.Now()
	return &ScanStatus{
		lastSuccess: now,
		lastError:   now,
	}
}

// UpdateSuccess 更新最后成功时间
func (s *ScanStatus) UpdateSuccess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSuccess = time.Now()
}

// UpdateError 更新最后错误时间
func (s *ScanStatus) UpdateError() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastError = time.Now()
}

// =============================================================================================
// 已删除的死代码（未使用）：
// GetLastSuccess, GetLastError, SetTotal, SetCompleted, GetProgress 方法
// =============================================================================================

// ProgressDisplay 进度条显示接口
type ProgressDisplay interface {
	Clear() error
	RenderBlank() error
}