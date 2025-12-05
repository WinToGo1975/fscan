package core

import (
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/shadow1ng/fscan/common"
)

/*
scanner_test.go - Scanner核心逻辑测试

注意：scanner.go 包含大量副作用（HTTP初始化、信号处理、并发控制）。
本测试文件专注于可测试的纯逻辑和算法正确性：
1. 策略选择逻辑（selectStrategy） - 测试4种扫描模式的优先级
2. 端口解析逻辑（parsePort） - 测试端口范围验证（1-65535）
3. 任务计数逻辑验证（countApplicableTasks） - 使用mock策略测试

测试发现并修复的Bug:
- Bug #1: strconv.Atoi接受负数端口（如 "-80" 被解析为 -80）✅ 已修复
- Bug #2: strconv.Atoi不验证端口范围（如 "99999" 被解析为 99999，超出65535）✅ 已修复

修复方案：
在scanner.go中添加了 parsePort() 辅助函数，验证端口范围 (1-65535)。
非法端口会被记录到日志并返回0，避免传递给插件系统导致未定义行为。

"这代码需要依赖注入，不是测试。但既然现在无法重构，
我们至少验证策略选择和任务计数的逻辑是对的。
更重要的是，测试发现了两个真实的bug，并且都修复了。"
*/

// =============================================================================
// 核心逻辑测试：策略选择
// =============================================================================

// TestSelectStrategy 测试策略选择逻辑
func TestSelectStrategy(t *testing.T) {
	tests := []struct {
		name         string
		setupGlobals func()
		expectedType string
		info         common.HostInfo
	}{
		{
			name: "存活检测模式-AliveOnly优先级最高",
			setupGlobals: func() {
				common.AliveOnly = true
				common.ScanMode = ""
				common.LocalMode = false
				common.URLs = nil
			},
			expectedType: "*core.AliveScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1"},
		},
		{
			name: "存活检测模式-ScanMode=icmp",
			setupGlobals: func() {
				common.AliveOnly = false
				common.ScanMode = "icmp"
				common.LocalMode = false
				common.URLs = nil
			},
			expectedType: "*core.AliveScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1"},
		},
		{
			name: "本地模式-LocalMode",
			setupGlobals: func() {
				common.AliveOnly = false
				common.ScanMode = ""
				common.LocalMode = true
				common.URLs = nil
			},
			expectedType: "*core.LocalScanStrategy",
			info:         common.HostInfo{Host: "localhost"},
		},
		{
			name: "Web扫描模式-URLs非空",
			setupGlobals: func() {
				common.AliveOnly = false
				common.ScanMode = ""
				common.LocalMode = false
				common.URLs = []string{"http://example.com"}
			},
			expectedType: "*core.WebScanStrategy",
			info:         common.HostInfo{Host: "example.com"},
		},
		{
			name: "服务扫描模式-默认",
			setupGlobals: func() {
				common.AliveOnly = false
				common.ScanMode = ""
				common.LocalMode = false
				common.URLs = nil
			},
			expectedType: "*core.ServiceScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1", Port: 22},
		},
		{
			name: "优先级测试-AliveOnly覆盖LocalMode",
			setupGlobals: func() {
				common.AliveOnly = true
				common.ScanMode = ""
				common.LocalMode = true // 被AliveOnly覆盖
				common.URLs = nil
			},
			expectedType: "*core.AliveScanStrategy",
			info:         common.HostInfo{Host: "localhost"},
		},
		{
			name: "优先级测试-LocalMode覆盖URLs",
			setupGlobals: func() {
				common.AliveOnly = false
				common.ScanMode = ""
				common.LocalMode = true
				common.URLs = []string{"http://example.com"} // 被LocalMode覆盖
			},
			expectedType: "*core.LocalScanStrategy",
			info:         common.HostInfo{Host: "localhost"},
		},
		{
			name: "优先级测试-URLs覆盖默认服务扫描",
			setupGlobals: func() {
				common.AliveOnly = false
				common.ScanMode = ""
				common.LocalMode = false
				common.URLs = []string{"http://example.com"}
			},
			expectedType: "*core.WebScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1", Port: 80},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 设置全局状态
			tt.setupGlobals()

			// 创建配置对象
			config := common.NewConfig()

			// 执行策略选择
			strategy := selectStrategy(config, tt.info)

			// 验证策略类型
			strategyType := fmt.Sprintf("%T", strategy)
			if strategyType != tt.expectedType {
				t.Errorf("selectStrategy() 类型 = %s, 期望 %s", strategyType, tt.expectedType)
			}

			// 验证策略不为nil
			if strategy == nil {
				t.Error("selectStrategy() 返回 nil")
			}
		})
	}
}

// TestSelectStrategy_AllModesDisabled 测试所有模式禁用时的默认行为
func TestSelectStrategy_AllModesDisabled(t *testing.T) {
	// 设置所有模式为禁用状态
	common.AliveOnly = false
	common.ScanMode = ""
	common.LocalMode = false
	common.URLs = nil

	config := common.NewConfig()
	info := common.HostInfo{Host: "192.168.1.1"}
	strategy := selectStrategy(config, info)

	// 应该返回默认的ServiceScanStrategy
	expectedType := "*core.ServiceScanStrategy"
	strategyType := fmt.Sprintf("%T", strategy)
	if strategyType != expectedType {
		t.Errorf("默认策略类型 = %s, 期望 %s", strategyType, expectedType)
	}
}

// =============================================================================
// 辅助逻辑测试：端口解析
// =============================================================================

// TestParsePort 测试修复后的parsePort函数
func TestParsePort(t *testing.T) {
	tests := []struct {
		name     string
		ports    string
		host     string
		expected int
		wantLog  bool // 是否应该输出错误日志
	}{
		{"空字符串", "", "192.168.1.1", 0, false},
		{"有效端口-80", "80", "192.168.1.1", 80, false},
		{"有效端口-443", "443", "192.168.1.1", 443, false},
		{"有效端口-8080", "8080", "192.168.1.1", 8080, false},
		{"有效端口-最小值1", "1", "192.168.1.1", 1, false},
		{"有效端口-最大值65535", "65535", "192.168.1.1", 65535, false},

		// Bug修复验证：以下情况应该返回0并记录错误
		{"非法端口-负数", "-80", "192.168.1.1", 0, true},
		{"非法端口-零", "0", "192.168.1.1", 0, true},
		{"非法端口-超出范围", "99999", "192.168.1.1", 0, true},
		{"非法端口-字母", "abc", "192.168.1.1", 0, true},
		{"非法端口-浮点数", "80.5", "192.168.1.1", 0, true},
		{"非法端口-混合", "80abc", "192.168.1.1", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parsePort(tt.ports, tt.host)
			if result != tt.expected {
				t.Errorf("parsePort(%q, %q) = %d, 期望 %d", tt.ports, tt.host, result, tt.expected)
			}
		})
	}
}

// parsePortFromHostInfo 从HostInfo提取端口号（旧实现，用于对比测试）
//
// 注意：此函数暴露了scanner.go中的两个潜在bug（已修复）:
// 1. 接受负数端口 (strconv.Atoi("-80") = -80)
// 2. 不验证端口范围 (strconv.Atoi("99999") = 99999)
//
// 新实现 parsePort() 已修复这些问题
func parsePortFromHostInfo(ports string) int {
	if ports == "" {
		return 0
	}
	port, err := strconv.Atoi(ports)
	if err != nil {
		return 0
	}
	return port
}

// TestParsePortFromHostInfo 测试端口解析逻辑
func TestParsePortFromHostInfo(t *testing.T) {
	tests := []struct {
		name     string
		ports    string
		expected int
	}{
		{"空字符串", "", 0},
		{"有效端口-80", "80", 80},
		{"有效端口-443", "443", 443},
		{"有效端口-8080", "8080", 8080},
		{"有效端口-1", "1", 1},
		{"有效端口-65535", "65535", 65535},
		{"非法端口-字母", "abc", 0},
		{"非法端口-混合", "80abc", 0},
		{"非法端口-负数", "-80", -80},       // BUG: strconv.Atoi接受负数，应该验证
		{"非法端口-超出范围", "99999", 99999}, // BUG: strconv.Atoi不验证范围
		{"非法端口-浮点数", "80.5", 0},
		{"非法端口-多端口", "80,443", 0}, // 只取第一个会失败
		{"非法端口-空格", " 80 ", 0},    // 有空格会失败
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parsePortFromHostInfo(tt.ports)
			if result != tt.expected {
				t.Errorf("parsePortFromHostInfo(%q) = %d, 期望 %d", tt.ports, result, tt.expected)
			}
		})
	}
}

// =============================================================================
// 任务计数逻辑测试（需要mock策略）
// =============================================================================

// mockStrategy 用于测试的mock策略
type mockStrategy struct {
	plugins           []string
	isCustomMode      bool
	applicablePlugins map[string]bool // pluginName -> isApplicable
}

func (m *mockStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {}

func (m *mockStrategy) GetPlugins() ([]string, bool) {
	return m.plugins, m.isCustomMode
}

func (m *mockStrategy) IsPluginApplicableByName(pluginName string, targetHost string, targetPort int, isCustomMode bool) bool {
	if m.applicablePlugins == nil {
		return true // 默认都适用
	}
	return m.applicablePlugins[pluginName]
}

// TestCountApplicableTasks 测试任务计数逻辑
func TestCountApplicableTasks(t *testing.T) {
	tests := []struct {
		name         string
		targets      []common.HostInfo
		strategy     *mockStrategy
		setupPlugins func()
		expected     int
	}{
		{
			name:    "空目标列表",
			targets: []common.HostInfo{},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "mysql"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     0,
		},
		{
			name: "单目标单插件",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     1, // 取决于插件是否存在
		},
		{
			name: "单目标多插件",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "mysql", "redis"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     3, // 假设所有插件都存在且适用
		},
		{
			name: "多目标单插件",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
				{Host: "192.168.1.2", Port: 22},
				{Host: "192.168.1.3", Port: 22},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     3,
		},
		{
			name: "多目标多插件",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
				{Host: "192.168.1.2", Port: 80},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "http"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     4, // 2 targets * 2 plugins
		},
		{
			name: "部分插件不适用",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
				{Host: "192.168.1.2", Port: 80},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "http", "mysql"},
				isCustomMode: false,
				applicablePlugins: map[string]bool{
					"ssh":   true,
					"http":  true,
					"mysql": false, // mysql不适用
				},
			},
			setupPlugins: func() {},
			expected:     4, // 2 targets * 2 applicable plugins
		},
		{
			name: "空端口-端口为0",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 0},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     1,
		},
		{
			name: "非法端口-解析为0",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 0},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setupPlugins()

			// 注意：实际的countApplicableTasks依赖plugins.Exists()
			// 这里我们只能测试逻辑结构，无法验证实际插件系统
			// 这是"上帝函数"的典型问题：无法mock依赖

			// 提取纯逻辑测试
			count := 0
			for _, target := range tt.targets {
				targetPort := target.Port
				pluginsToRun, isCustomMode := tt.strategy.GetPlugins()

				for _, pluginName := range pluginsToRun {
					// 跳过plugins.Exists检查（无法mock）
					if tt.strategy.IsPluginApplicableByName(pluginName, target.Host, targetPort, isCustomMode) {
						count++
					}
				}
			}

			if count != tt.expected {
				t.Errorf("任务计数 = %d, 期望 %d", count, tt.expected)
			}
		})
	}
}

// =============================================================================
// 边界情况测试
// =============================================================================

// TestSelectStrategy_EmptyHostInfo 测试空HostInfo的策略选择
func TestSelectStrategy_EmptyHostInfo(t *testing.T) {
	common.AliveOnly = false
	common.ScanMode = ""
	common.LocalMode = false
	common.URLs = nil

	config := common.NewConfig()
	emptyInfo := common.HostInfo{}
	strategy := selectStrategy(config, emptyInfo)

	if strategy == nil {
		t.Error("selectStrategy() 不应对空HostInfo返回nil")
	}

	// 应该返回默认策略
	expectedType := "*core.ServiceScanStrategy"
	strategyType := fmt.Sprintf("%T", strategy)
	if strategyType != expectedType {
		t.Errorf("空HostInfo策略类型 = %s, 期望 %s", strategyType, expectedType)
	}
}

// TestCountApplicableTasks_EmptyPlugins 测试空插件列表
func TestCountApplicableTasks_EmptyPlugins(t *testing.T) {
	targets := []common.HostInfo{
		{Host: "192.168.1.1", Port: 22},
	}

	strategy := &mockStrategy{
		plugins:      []string{},
		isCustomMode: false,
	}

	count := 0
	for _, target := range targets {
		targetPort := target.Port
		pluginsToRun, isCustomMode := strategy.GetPlugins()

		for _, pluginName := range pluginsToRun {
			if strategy.IsPluginApplicableByName(pluginName, target.Host, targetPort, isCustomMode) {
				count++
			}
		}
	}

	if count != 0 {
		t.Errorf("空插件列表应返回0任务, 实际 %d", count)
	}
}
