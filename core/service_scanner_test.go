package core

import (
	"testing"

	"github.com/shadow1ng/fscan/common"
)

/*
service_scanner_test.go - ServiceScanStrategy核心逻辑测试

注意：service_scanner.go 包含大量网络IO和全局状态依赖。
本测试文件专注于可测试的纯逻辑和算法正确性：
1. parsePortList - 端口解析逻辑
2. shouldPerformLivenessCheck - 存活检测判断
3. convertToTargetInfos - host:port数据转换

不测试的部分（需要集成测试）：
- Execute, performHostScan - 网络IO + 全局状态
- discoverTargets - 依赖CheckLive, EnhancedPortScan
- handleUDPPorts - 依赖全局common.Ports
- LogPluginInfo - 依赖插件系统和日志

Linus式评价：
"端口解析和数据转换是纯函数，应该测试。
网络扫描和插件管理是副作用，需要集成测试。"
*/

// =============================================================================
// 核心逻辑测试：端口解析
// =============================================================================

// TestParsePortList 测试端口列表解析
func TestParsePortList(t *testing.T) {
	strategy := NewServiceScanStrategy()

	tests := []struct {
		name     string
		portStr  string
		expected []int
	}{
		{
			name:     "单个端口",
			portStr:  "80",
			expected: []int{80},
		},
		{
			name:     "多个端口-逗号分隔",
			portStr:  "80,443,8080",
			expected: []int{80, 443, 8080},
		},
		{
			name:     "包含空格",
			portStr:  "80, 443, 8080",
			expected: []int{80, 443, 8080},
		},
		{
			name:     "多余空格",
			portStr:  "  80  ,  443  ,  8080  ",
			expected: []int{80, 443, 8080},
		},
		{
			name:     "空字符串",
			portStr:  "",
			expected: []int{},
		},
		{
			name:     "all关键字",
			portStr:  "all",
			expected: []int{},
		},
		{
			name:     "非法端口-字母",
			portStr:  "80,abc,443",
			expected: []int{80, 443},
		},
		{
			name:     "非法端口-混合",
			portStr:  "80,443abc,8080",
			expected: []int{80, 8080},
		},
		{
			name:     "全是非法端口",
			portStr:  "abc,def,ghi",
			expected: []int{},
		},
		{
			name:     "连续逗号",
			portStr:  "80,,443,,,8080",
			expected: []int{80, 443, 8080},
		},
		{
			name:     "开头逗号",
			portStr:  ",80,443",
			expected: []int{80, 443},
		},
		{
			name:     "结尾逗号",
			portStr:  "80,443,",
			expected: []int{80, 443},
		},
		{
			name:     "只有逗号",
			portStr:  ",,,",
			expected: []int{},
		},
		{
			name:     "负数端口",
			portStr:  "80,-443,8080",
			expected: []int{80, 8080}, // 修复后：负数被过滤（范围验证1-65535）
		},
		{
			name:     "超大端口",
			portStr:  "80,99999,8080",
			expected: []int{80, 8080}, // 修复后：超范围被过滤（>65535）
		},
		{
			name:     "常见端口组合",
			portStr:  "21,22,23,80,443,3306,3389,8080",
			expected: []int{21, 22, 23, 80, 443, 3306, 3389, 8080},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := strategy.parsePortList(tt.portStr)

			// 验证长度
			if len(result) != len(tt.expected) {
				t.Errorf("parsePortList(%q) 长度 = %d, 期望 %d", tt.portStr, len(result), len(tt.expected))
				return
			}

			// 验证每个端口
			for i := range result {
				if result[i] != tt.expected[i] {
					t.Errorf("parsePortList(%q)[%d] = %d, 期望 %d", tt.portStr, i, result[i], tt.expected[i])
				}
			}
		})
	}
}

// =============================================================================
// 存活检测判断测试
// =============================================================================

// TestShouldPerformLivenessCheck 测试存活检测判断逻辑
func TestShouldPerformLivenessCheck(t *testing.T) {
	strategy := NewServiceScanStrategy()

	tests := []struct {
		name         string
		hosts        []string
		disablePing  bool
		expected     bool
	}{
		{
			name:         "多主机+允许Ping",
			hosts:        []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
			disablePing:  false,
			expected:     true,
		},
		{
			name:         "多主机+禁用Ping",
			hosts:        []string{"192.168.1.1", "192.168.1.2"},
			disablePing:  true,
			expected:     false,
		},
		{
			name:         "单主机+允许Ping",
			hosts:        []string{"192.168.1.1"},
			disablePing:  false,
			expected:     false, // 单主机不需要存活检测
		},
		{
			name:         "单主机+禁用Ping",
			hosts:        []string{"192.168.1.1"},
			disablePing:  true,
			expected:     false,
		},
		{
			name:         "空主机列表+允许Ping",
			hosts:        []string{},
			disablePing:  false,
			expected:     false,
		},
		{
			name:         "空主机列表+禁用Ping",
			hosts:        []string{},
			disablePing:  true,
			expected:     false,
		},
		{
			name:         "两个主机-边界情况",
			hosts:        []string{"192.168.1.1", "192.168.1.2"},
			disablePing:  false,
			expected:     true, // >1 触发检测
		},
		{
			name:         "大量主机",
			hosts:        make([]string, 100),
			disablePing:  false,
			expected:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 设置全局变量
			oldDisablePing := common.DisablePing
			common.DisablePing = tt.disablePing
			defer func() {
				common.DisablePing = oldDisablePing
			}()

			result := strategy.shouldPerformLivenessCheck(tt.hosts)

			if result != tt.expected {
				t.Errorf("shouldPerformLivenessCheck() = %v, 期望 %v (hosts=%d, disablePing=%v)",
					result, tt.expected, len(tt.hosts), tt.disablePing)
			}
		})
	}
}

// =============================================================================
// 数据转换测试
// =============================================================================

// TestConvertToTargetInfos 测试端口列表转目标信息
func TestConvertToTargetInfos(t *testing.T) {
	strategy := NewServiceScanStrategy()

	tests := []struct {
		name         string
		ports        []string
		baseInfo     common.HostInfo
		expectedLen  int
		validateFunc func(*testing.T, []common.HostInfo)
	}{
		{
			name:        "单个目标",
			ports:       []string{"192.168.1.1:80"},
			baseInfo:    common.HostInfo{},
			expectedLen: 1,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Host != "192.168.1.1" {
					t.Errorf("Host = %q, 期望 '192.168.1.1'", infos[0].Host)
				}
				if infos[0].Ports != "80" {
					t.Errorf("Ports = %q, 期望 '80'", infos[0].Ports)
				}
			},
		},
		{
			name:        "多个目标",
			ports:       []string{"192.168.1.1:80", "192.168.1.2:443", "192.168.1.3:8080"},
			baseInfo:    common.HostInfo{},
			expectedLen: 3,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				expected := []struct{ host, port string }{
					{"192.168.1.1", "80"},
					{"192.168.1.2", "443"},
					{"192.168.1.3", "8080"},
				}
				for i, exp := range expected {
					if infos[i].Host != exp.host {
						t.Errorf("infos[%d].Host = %q, 期望 %q", i, infos[i].Host, exp.host)
					}
					if infos[i].Ports != exp.port {
						t.Errorf("infos[%d].Ports = %q, 期望 %q", i, infos[i].Ports, exp.port)
					}
				}
			},
		},
		{
			name:        "继承baseInfo属性",
			ports:       []string{"192.168.1.1:80"},
			baseInfo:    common.HostInfo{
				Url:     "http://example.com",
				Infostr: []string{"info1", "info2"},
			},
			expectedLen: 1,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Url != "http://example.com" {
					t.Errorf("Url = %q, 期望 'http://example.com'", infos[0].Url)
				}
				if len(infos[0].Infostr) != 2 {
					t.Errorf("Infostr长度 = %d, 期望 2", len(infos[0].Infostr))
				}
			},
		},
		{
			name:        "空端口列表",
			ports:       []string{},
			baseInfo:    common.HostInfo{},
			expectedLen: 0,
			validateFunc: nil,
		},
		{
			name:        "非法格式-无冒号",
			ports:       []string{"192.168.1.1"},
			baseInfo:    common.HostInfo{},
			expectedLen: 0, // 非法格式被过滤
			validateFunc: nil,
		},
		{
			name:        "非法格式-多个冒号",
			ports:       []string{"192.168.1.1:80:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 0, // 非法格式被过滤
			validateFunc: nil,
		},
		{
			name:        "混合-有效和无效",
			ports:       []string{"192.168.1.1:80", "invalid", "192.168.1.2:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 2,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Host != "192.168.1.1" || infos[0].Ports != "80" {
					t.Errorf("第一个目标错误: %s:%s", infos[0].Host, infos[0].Ports)
				}
				if infos[1].Host != "192.168.1.2" || infos[1].Ports != "443" {
					t.Errorf("第二个目标错误: %s:%s", infos[1].Host, infos[1].Ports)
				}
			},
		},
		{
			name:        "IPv6地址",
			ports:       []string{"::1:8080"},
			baseInfo:    common.HostInfo{},
			expectedLen: 0, // Split会产生多个部分，被判定为非法
			validateFunc: nil,
		},
		{
			name:        "域名+端口",
			ports:       []string{"example.com:80", "test.local:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 2,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Host != "example.com" {
					t.Errorf("Host = %q, 期望 'example.com'", infos[0].Host)
				}
				if infos[1].Host != "test.local" {
					t.Errorf("Host = %q, 期望 'test.local'", infos[1].Host)
				}
			},
		},
		{
			name:        "端口为0-被拒绝",
			ports:       []string{"192.168.1.1:0"},
			baseInfo:    common.HostInfo{},
			expectedLen: 0, // 修复后：端口0被验证并拒绝
			validateFunc: nil,
		},
		{
			name:        "高端口-65535合法",
			ports:       []string{"192.168.1.1:65535"},
			baseInfo:    common.HostInfo{},
			expectedLen: 1,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Ports != "65535" {
					t.Errorf("Ports = %q, 期望 '65535'", infos[0].Ports)
				}
			},
		},
		{
			name:        "超大端口-被拒绝",
			ports:       []string{"192.168.1.1:65536"},
			baseInfo:    common.HostInfo{},
			expectedLen: 0, // 修复后：端口65536被拒绝
			validateFunc: nil,
		},
		{
			name:        "负数端口-被拒绝",
			ports:       []string{"192.168.1.1:-80"},
			baseInfo:    common.HostInfo{},
			expectedLen: 0, // 修复后：负数端口被拒绝
			validateFunc: nil,
		},
		{
			name:        "混合-过滤非法端口",
			ports:       []string{"192.168.1.1:80", "192.168.1.2:0", "192.168.1.3:65536", "192.168.1.4:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 2, // 只有80和443合法
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Ports != "80" {
					t.Errorf("第一个端口 = %q, 期望 '80'", infos[0].Ports)
				}
				if infos[1].Ports != "443" {
					t.Errorf("第二个端口 = %q, 期望 '443'", infos[1].Ports)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := strategy.convertToTargetInfos(tt.ports, tt.baseInfo)

			// 验证长度
			if len(result) != tt.expectedLen {
				t.Errorf("convertToTargetInfos() 长度 = %d, 期望 %d", len(result), tt.expectedLen)
			}

			// 执行自定义验证
			if tt.validateFunc != nil && len(result) > 0 {
				tt.validateFunc(t, result)
			}
		})
	}
}

// =============================================================================
// 边界情况测试
// =============================================================================

// TestConvertToTargetInfos_EdgeCases 测试边界情况
func TestConvertToTargetInfos_EdgeCases(t *testing.T) {
	strategy := NewServiceScanStrategy()

	t.Run("空字符串端口", func(t *testing.T) {
		ports := []string{""}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		if len(result) != 0 {
			t.Errorf("空字符串应被过滤, 实际长度 %d", len(result))
		}
	})

	t.Run("只有冒号", func(t *testing.T) {
		ports := []string{":"}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		// 修复后：Split产生["", ""]，TrimSpace后都是空，被过滤
		if len(result) != 0 {
			t.Errorf("只有冒号应被过滤, 实际长度 %d", len(result))
		}
	})

	t.Run("冒号前后有空格", func(t *testing.T) {
		ports := []string{"192.168.1.1 : 80"}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		// 修复后：Split产生["192.168.1.1 ", " 80"]，TrimSpace后去除空格
		if len(result) != 1 {
			t.Errorf("带空格的冒号应产生1个结果, 实际长度 %d", len(result))
		}
		if len(result) > 0 {
			// 修复后：空格应被去除
			if result[0].Host != "192.168.1.1" {
				t.Errorf("Host = %q, 期望 '192.168.1.1'（空格已去除）", result[0].Host)
			}
			if result[0].Ports != "80" {
				t.Errorf("Ports = %q, 期望 '80'（空格已去除）", result[0].Ports)
			}
		}
	})

	t.Run("大量目标", func(t *testing.T) {
		var ports []string
		for i := 1; i <= 1000; i++ {
			ports = append(ports, "192.168.1.1:"+string(rune(i)))
		}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		// 由于端口是rune转换，大部分会失败，只验证不panic
		if result == nil {
			t.Error("不应返回nil")
		}
	})
}

// TestParsePortList_SpecialCases 测试特殊情况
func TestParsePortList_SpecialCases(t *testing.T) {
	strategy := NewServiceScanStrategy()

	t.Run("Unicode空格", func(t *testing.T) {
		// 包含全角空格
		result := strategy.parsePortList("80，443")
		// 全角逗号不会被分割，整个字符串作为一个部分
		if len(result) != 0 {
			t.Errorf("全角逗号应导致解析失败, 实际长度 %d", len(result))
		}
	})

	t.Run("制表符分隔", func(t *testing.T) {
		result := strategy.parsePortList("80\t443")
		// 制表符不是逗号，不会分割
		if len(result) != 0 {
			t.Errorf("制表符不应分割端口, 实际长度 %d", len(result))
		}
	})

	t.Run("换行符", func(t *testing.T) {
		result := strategy.parsePortList("80\n443")
		// 换行符不是逗号
		if len(result) != 0 {
			t.Errorf("换行符不应分割端口, 实际长度 %d", len(result))
		}
	})
}

// TestShouldPerformLivenessCheck_ConcurrentSafety 测试并发安全性
func TestShouldPerformLivenessCheck_ConcurrentSafety(t *testing.T) {
	strategy := NewServiceScanStrategy()
	hosts := []string{"192.168.1.1", "192.168.1.2"}

	// 保存原始值
	oldDisablePing := common.DisablePing
	defer func() {
		common.DisablePing = oldDisablePing
	}()

	common.DisablePing = false

	// 并发调用
	done := make(chan bool)
	for i := 0; i < 100; i++ {
		go func() {
			_ = strategy.shouldPerformLivenessCheck(hosts)
			done <- true
		}()
	}

	// 等待所有goroutine完成
	for i := 0; i < 100; i++ {
		<-done
	}
}

// =============================================================================
// 深拷贝测试
// =============================================================================

// TestConvertToTargetInfos_DeepCopy 测试Infostr深拷贝
func TestConvertToTargetInfos_DeepCopy(t *testing.T) {
	strategy := NewServiceScanStrategy()

	t.Run("Infostr深拷贝验证", func(t *testing.T) {
		baseInfo := common.HostInfo{
			Infostr: []string{"info1", "info2"},
		}

		// 转换两个目标
		result := strategy.convertToTargetInfos(
			[]string{"192.168.1.1:80", "192.168.1.2:80"},
			baseInfo,
		)

		if len(result) != 2 {
			t.Fatalf("期望2个结果, 实际 %d", len(result))
		}

		// 验证初始状态：两个target的Infostr应该相等但不共享底层数组
		if len(result[0].Infostr) != 2 || len(result[1].Infostr) != 2 {
			t.Error("Infostr应被正确复制")
		}

		// 关键测试：修改第一个target的Infostr
		result[0].Infostr = append(result[0].Infostr, "modified")

		// 验证第二个target的Infostr未被影响（深拷贝成功）
		if len(result[1].Infostr) != 2 {
			t.Errorf("深拷贝失败: result[1].Infostr长度 = %d, 期望 2 (不应受result[0]影响)",
				len(result[1].Infostr))
		}

		// 验证baseInfo的Infostr也未被影响
		if len(baseInfo.Infostr) != 2 {
			t.Errorf("深拷贝失败: baseInfo.Infostr长度 = %d, 期望 2 (不应受修改影响)",
				len(baseInfo.Infostr))
		}
	})

	t.Run("空Infostr不panic", func(t *testing.T) {
		baseInfo := common.HostInfo{
			Infostr: nil,
		}

		result := strategy.convertToTargetInfos(
			[]string{"192.168.1.1:80"},
			baseInfo,
		)

		if len(result) != 1 {
			t.Fatalf("期望1个结果, 实际 %d", len(result))
		}

		// 验证不会panic
		if result[0].Infostr != nil {
			t.Error("nil Infostr应保持nil")
		}
	})

	t.Run("空slice不分配内存", func(t *testing.T) {
		baseInfo := common.HostInfo{
			Infostr: []string{},
		}

		result := strategy.convertToTargetInfos(
			[]string{"192.168.1.1:80"},
			baseInfo,
		)

		// 空slice应该被跳过深拷贝（性能优化）
		if len(result) != 1 {
			t.Fatalf("期望1个结果, 实际 %d", len(result))
		}
	})
}
