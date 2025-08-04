package config

import (
	"sync"
	"time"

	"github.com/schollz/progressbar/v3"
)

// Manager 配置管理器，统一管理所有配置
type Manager struct {
	mu                sync.RWMutex
	config            *Config
	serviceDict       *ServiceDictionary
	probeMapping      *ProbeMapping
	scanOptions       *ScanOptionsManager
	initialized       bool
	lastUpdate        time.Time
}

// NewManager 创建配置管理器
func NewManager() *Manager {
	m := &Manager{
		config:            NewConfig(),
		serviceDict:       NewServiceDictionary(),
		probeMapping:      NewProbeMapping(),
		scanOptions:       NewScanOptionsManager(),
		initialized:       true,
		lastUpdate:        time.Now(),
	}
	
	// 设置默认值
	m.scanOptions.SetDefaults()
	
	return m
}

// GetConfig 获取完整配置
func (m *Manager) GetConfig() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.scanOptions.GetConfig()
}

// SetConfig 设置完整配置
func (m *Manager) SetConfig(config *Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	if config != nil {
		m.scanOptions.SetConfig(config)
		m.config = config
		m.lastUpdate = time.Now()
	}
}

// GetServiceDictionary 获取服务字典管理器
func (m *Manager) GetServiceDictionary() *ServiceDictionary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.serviceDict
}

// GetProbeMapping 获取探测器映射管理器
func (m *Manager) GetProbeMapping() *ProbeMapping {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.probeMapping
}

// GetScanOptions 获取扫描选项管理器
func (m *Manager) GetScanOptions() *ScanOptionsManager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.scanOptions
}

// SetProgressBar 设置进度条
func (m *Manager) SetProgressBar(pb *progressbar.ProgressBar) {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	if m.config.Application != nil {
		m.config.Application.ProgressBar = pb
		m.lastUpdate = time.Now()
	}
}

// GetProgressBar 获取进度条
func (m *Manager) GetProgressBar() *progressbar.ProgressBar {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	if m.config.Application != nil {
		return m.config.Application.ProgressBar
	}
	return nil
}

// GetVersion 获取版本信息
func (m *Manager) GetVersion() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.config.Application.Version.Full
}

// SetVersion 设置版本信息
func (m *Manager) SetVersion(version string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	if m.config.Application != nil {
		m.config.Application.Version.Full = version
		m.lastUpdate = time.Now()
	}
}

// GetOutputMutex 获取输出互斥锁
func (m *Manager) GetOutputMutex() *sync.Mutex {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	if m.config.Application != nil {
		return &m.config.Application.OutputMutex
	}
	return &sync.Mutex{}
}

// SetDefaults 设置所有模块的默认值
func (m *Manager) SetDefaults() {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	m.scanOptions.SetDefaults()
	m.serviceDict.ResetToDefaults()
	m.probeMapping.ResetToDefaults()
	
	// 设置应用程序默认值
	if m.config.Application != nil {
		m.config.Application.Version = Version{
			Major: 2,
			Minor: 0,
			Patch: 2,
			Full:  "2.0.2",
		}
	}
	
	m.lastUpdate = time.Now()
}

// ValidateAll 验证所有配置
func (m *Manager) ValidateAll() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	var warnings []string
	
	// 验证扫描选项
	warnings = append(warnings, m.scanOptions.ValidateConfig()...)
	
	// 可以添加其他模块的验证逻辑
	
	return warnings
}

// GetSummary 获取完整配置摘要
func (m *Manager) GetSummary() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	summary := m.scanOptions.GetSummary()
	
	// 添加其他模块信息
	summary["service_count"] = len(m.serviceDict.GetServiceNames())
	summary["password_count"] = m.serviceDict.GetPasswordCount()
	summary["mapped_ports_count"] = len(m.probeMapping.GetMappedPorts())
	summary["version"] = m.GetVersion()
	summary["last_updated"] = m.lastUpdate
	
	return summary
}

// Reset 重置所有配置为默认值
func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	m.config = NewConfig()
	m.serviceDict.ResetToDefaults()
	m.probeMapping.ResetToDefaults()
	m.scanOptions = NewScanOptionsManager()
	m.scanOptions.SetDefaults()
	m.lastUpdate = time.Now()
}

// IsInitialized 检查是否已初始化
func (m *Manager) IsInitialized() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.initialized
}

// GetLastUpdate 获取最后更新时间
func (m *Manager) GetLastUpdate() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return m.lastUpdate
}

// 全局配置管理器实例
var (
	globalManager *Manager
	managerOnce   sync.Once
)

// GetGlobalManager 获取全局配置管理器实例
func GetGlobalManager() *Manager {
	managerOnce.Do(func() {
		globalManager = NewManager()
	})
	return globalManager
}

// SetGlobalManager 设置全局配置管理器实例
func SetGlobalManager(manager *Manager) {
	globalManager = manager
}

// 便利函数，直接使用全局实例

// GetGlobalConfig 获取全局配置
func GetGlobalManagerConfig() *Config {
	return GetGlobalManager().GetConfig()
}

// SetGlobalManagerConfig 设置全局配置
func SetGlobalManagerConfig(config *Config) {
	GetGlobalManager().SetConfig(config)
}

// GetGlobalVersion 获取全局版本信息
func GetGlobalVersion() string {
	return GetGlobalManager().GetVersion()
}

// SetGlobalVersion 设置全局版本信息
func SetGlobalVersion(version string) {
	GetGlobalManager().SetVersion(version)
}

// GetGlobalProgressBar 获取全局进度条
func GetGlobalProgressBar() *progressbar.ProgressBar {
	return GetGlobalManager().GetProgressBar()
}

// SetGlobalProgressBar 设置全局进度条
func SetGlobalProgressBar(pb *progressbar.ProgressBar) {
	GetGlobalManager().SetProgressBar(pb)
}

// GetGlobalOutputMutex 获取全局输出互斥锁
func GetGlobalOutputMutex() *sync.Mutex {
	return GetGlobalManager().GetOutputMutex()
}

// SetGlobalDefaults 设置全局默认值
func SetGlobalManagerDefaults() {
	GetGlobalManager().SetDefaults()
}

// ValidateAllGlobal 验证全局配置
func ValidateAllGlobal() []string {
	return GetGlobalManager().ValidateAll()
}

// GetGlobalManagerSummary 获取全局配置摘要
func GetGlobalManagerSummary() map[string]interface{} {
	return GetGlobalManager().GetSummary()
}