package logging

import (
	"sync"
	"time"

	"github.com/fatih/color"
)

// LogLevel 日志级别类型
type LogLevel string

// 定义系统支持的日志级别常量
const (
	LevelAll           LogLevel = "ALL"            // 显示所有级别日志
	LevelError         LogLevel = "ERROR"          // 仅显示错误日志
	LevelBase          LogLevel = "BASE"           // 仅显示基础信息日志
	LevelInfo          LogLevel = "INFO"           // 仅显示信息日志
	LevelSuccess       LogLevel = "SUCCESS"        // 仅显示成功日志
	LevelDebug         LogLevel = "DEBUG"          // 仅显示调试日志
	LevelInfoSuccess   LogLevel = "INFO_SUCCESS"   // 仅显示信息和成功日志
	LevelBaseInfoSuccess LogLevel = "BASE_INFO_SUCCESS" // 显示基础、信息和成功日志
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
	LevelColors   map[LogLevel]color.Attribute `json:"-"` // 级别颜色映射
}

// DefaultLoggerConfig 默认日志器配置
func DefaultLoggerConfig() *LoggerConfig {
	return &LoggerConfig{
		Level:       LevelAll,
		EnableColor: true,
		SlowOutput:  false,
		ShowProgress: true,
		StartTime:   time.Now(),
		LevelColors: map[LogLevel]color.Attribute{
			LevelError:   color.FgBlue,   // 错误日志显示蓝色
			LevelBase:    color.FgYellow, // 基础日志显示黄色
			LevelInfo:    color.FgGreen,  // 信息日志显示绿色
			LevelSuccess: color.FgRed,    // 成功日志显示红色
			LevelDebug:   color.FgWhite,  // 调试日志显示白色
		},
	}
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

// GetLastSuccess 获取最后成功时间
func (s *ScanStatus) GetLastSuccess() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSuccess
}

// GetLastError 获取最后错误时间
func (s *ScanStatus) GetLastError() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastError
}

// SetTotal 设置总任务数
func (s *ScanStatus) SetTotal(total int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total = total
}

// SetCompleted 设置已完成任务数
func (s *ScanStatus) SetCompleted(completed int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed = completed
}

// GetProgress 获取进度信息
func (s *ScanStatus) GetProgress() (int64, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.completed, s.total
}

// ProgressDisplay 进度条显示接口
type ProgressDisplay interface {
	Clear() error
	RenderBlank() error
}