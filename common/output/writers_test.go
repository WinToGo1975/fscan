package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

/*
writers_test.go - 输出写入器测试

测试目标：TXTWriter, JSONWriter, CSVWriter
价值：输出写入器是用户唯一能看到扫描结果的途径，错误会导致：
  - 数据丢失（用户几小时的扫描白干）
  - 格式错误（无法解析结果文件）
  - 程序崩溃（影响正在进行的扫描）

Linus式评价：
"输出是用户唯一关心的东西。如果结果丢了或错了，你的工具就是垃圾。
这不是可选测试，这是生存测试。"
*/

// =============================================================================
// 测试辅助函数
// =============================================================================

// createTestDir 创建临时测试目录
func createTestDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// readFileContent 读取文件内容
func readFileContent(t *testing.T, filePath string) string {
	t.Helper()

	content, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}

	return string(content)
}

// createTestResult 创建测试用扫描结果
func createTestResult(resultType ResultType, target, status string, details map[string]interface{}) *ScanResult {
	return &ScanResult{
		Time:    time.Date(2024, 10, 3, 12, 0, 0, 0, time.UTC),
		Type:    resultType,
		Target:  target,
		Status:  status,
		Details: details,
	}
}

// =============================================================================
// TXTWriter - 基础功能测试
// =============================================================================

// TestTXTWriter_BasicWrite 测试基本写入功能
//
// 这是最重要的测试：验证核心数据流是否正确
// ScanResult → 格式化 → 文件 → 可读取
//
// Linus: "这是地基。地基不稳，楼塌。"
func TestTXTWriter_BasicWrite(t *testing.T) {
	// 创建临时目录和文件路径
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_basic.txt")

	// 创建writer
	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建TXTWriter失败: %v", err)
	}
	defer writer.Close()

	// 写入头部（TXT格式无需头部，应该成功但不做任何事）
	if err := writer.WriteHeader(); err != nil {
		t.Errorf("WriteHeader()失败: %v", err)
	}

	// 创建测试结果
	result := createTestResult(
		TypeHost,
		"192.168.1.1:80",
		"OPEN",
		map[string]interface{}{
			"service": "http",
			"version": "nginx/1.18",
		},
	)

	// 写入结果
	if err := writer.Write(result); err != nil {
		t.Fatalf("Write()失败: %v", err)
	}

	// 关闭writer（确保数据刷盘）
	if err := writer.Close(); err != nil {
		t.Fatalf("Close()失败: %v", err)
	}

	// 读取并验证文件内容
	content := readFileContent(t, filePath)

	// 验证：内容非空
	if content == "" {
		t.Fatal("文件内容为空")
	}

	// 验证：包含必要的字段
	requiredFields := []string{
		"2024-10-03 12:00:00", // 时间
		"HOST",                // 类型
		"192.168.1.1:80",      // 目标
		"OPEN",                // 状态
	}

	for _, field := range requiredFields {
		if !strings.Contains(content, field) {
			t.Errorf("输出缺少字段: %s\n实际输出: %s", field, content)
		}
	}

	// 验证：包含Details字段（顺序不确定，只验证存在）
	detailFields := []string{"service", "http", "version", "nginx/1.18"}
	for _, field := range detailFields {
		if !strings.Contains(content, field) {
			t.Errorf("输出缺少Details字段: %s\n实际输出: %s", field, content)
		}
	}

	// 验证：只有一行（不包含空行）
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) != 1 {
		t.Errorf("期望1行输出，实际%d行: %v", len(lines), lines)
	}

	// 验证：以换行符结尾
	if !strings.HasSuffix(content, "\n") {
		t.Error("输出应该以换行符结尾")
	}

	t.Logf("✓ 基本写入测试通过\n  输出内容: %s", strings.TrimSpace(content))
}

// TestTXTWriter_EmptyDetails 测试空Details的处理
//
// 验证：当Details为空或nil时，输出格式正确
//
// Linus: "空值是最常见的特殊情况。处理不好就是bug。"
func TestTXTWriter_EmptyDetails(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name    string
		details map[string]interface{}
	}{
		{
			name:    "nil Details",
			details: nil,
		},
		{
			name:    "empty Details",
			details: map[string]interface{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(dir, tt.name+".txt")
			writer, err := NewTXTWriter(filePath)
			if err != nil {
				t.Fatalf("创建writer失败: %v", err)
			}
			defer writer.Close()

			result := createTestResult(TypePort, "192.168.1.1:22", "OPEN", tt.details)

			if err := writer.Write(result); err != nil {
				t.Fatalf("Write()失败: %v", err)
			}

			if err := writer.Close(); err != nil {
				t.Fatalf("Close()失败: %v", err)
			}

			content := readFileContent(t, filePath)

			// 验证：不应该有多余的空格
			if strings.Contains(content, "  ") {
				t.Errorf("输出包含多余的空格: %s", content)
			}

			// 验证：格式正确（时间 类型 目标 状态，无Details部分）
			expected := "[2024-10-03 12:00:00] PORT 192.168.1.1:22 OPEN\n"
			if content != expected {
				t.Errorf("输出格式错误\n期望: %s实际: %s", expected, content)
			}

			t.Logf("✓ %s 测试通过", tt.name)
		})
	}
}

// TestTXTWriter_MultipleWrites 测试多次写入
//
// 验证：多次写入不会相互干扰，每条记录独立一行
//
// Linus: "一次work不算work，一千次work才算work。"
func TestTXTWriter_MultipleWrites(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_multiple.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}
	defer writer.Close()

	// 写入多条结果
	results := []*ScanResult{
		createTestResult(TypeHost, "192.168.1.1", "ALIVE", nil),
		createTestResult(TypePort, "192.168.1.1:80", "OPEN", map[string]interface{}{"service": "http"}),
		createTestResult(TypePort, "192.168.1.1:443", "OPEN", map[string]interface{}{"service": "https"}),
		createTestResult(TypeVuln, "192.168.1.1", "CVE-2024-1234", map[string]interface{}{"severity": "high"}),
	}

	for _, result := range results {
		if err := writer.Write(result); err != nil {
			t.Fatalf("Write()失败: %v", err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close()失败: %v", err)
	}

	content := readFileContent(t, filePath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	// 验证：行数正确
	if len(lines) != len(results) {
		t.Errorf("期望%d行，实际%d行", len(results), len(lines))
	}

	// 验证：每行包含对应的目标
	expectedTargets := []string{"192.168.1.1", "192.168.1.1:80", "192.168.1.1:443", "192.168.1.1"}
	for i, target := range expectedTargets {
		if !strings.Contains(lines[i], target) {
			t.Errorf("第%d行缺少目标%s: %s", i+1, target, lines[i])
		}
	}

	// 验证：类型正确
	expectedTypes := []string{"HOST", "PORT", "PORT", "VULN"}
	for i, typ := range expectedTypes {
		if !strings.Contains(lines[i], typ) {
			t.Errorf("第%d行缺少类型%s: %s", i+1, typ, lines[i])
		}
	}

	t.Logf("✓ 多次写入测试通过（%d条记录）", len(results))
}

// TestTXTWriter_GetFormat 测试格式类型获取
func TestTXTWriter_GetFormat(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_format.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}
	defer writer.Close()

	format := writer.GetFormat()
	if format != FormatTXT {
		t.Errorf("GetFormat() = %v, want %v", format, FormatTXT)
	}
}

// =============================================================================
// TXTWriter - 错误处理测试
// =============================================================================

// TestTXTWriter_NilResult 测试 nil result 处理
//
// 这是防御性编程的基础：公开函数必须检查 nil
//
// Linus: "nil 检查是最基本的防御。没有 nil 检查的函数是 bug。"
func TestTXTWriter_NilResult(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_nil.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}
	defer writer.Close()

	// 写入 nil result 应该返回错误，而不是 panic
	err = writer.Write(nil)
	if err == nil {
		t.Fatal("Write(nil) 应该返回错误")
	}

	// 验证错误消息
	expectedMsg := "result cannot be nil"
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Errorf("错误消息 = %q, 应包含 %q", err.Error(), expectedMsg)
	}

	// 验证没有写入任何内容
	if err := writer.Close(); err != nil {
		t.Fatalf("Close()失败: %v", err)
	}

	content := readFileContent(t, filePath)
	if content != "" {
		t.Errorf("nil result 不应写入任何内容，实际写入: %s", content)
	}

	t.Logf("✓ nil result 正确处理（返回错误而非 panic）")
}

// TestTXTWriter_ClosedWriter 测试关闭后写入
//
// 验证：关闭后的 writer 应该拒绝写入
//
// Linus: "状态检查。使用已关闭的资源是经典的 bug 来源。"
func TestTXTWriter_ClosedWriter(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_closed.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}

	// 先关闭 writer
	if closeErr := writer.Close(); closeErr != nil {
		t.Fatalf("Close()失败: %v", closeErr)
	}

	// 尝试写入已关闭的 writer
	result := createTestResult(TypeHost, "192.168.1.1", "ALIVE", nil)
	err = writer.Write(result)

	if err == nil {
		t.Fatal("向已关闭的writer写入应该返回错误")
	}

	// 验证错误消息
	expectedMsg := "writer is closed"
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Errorf("错误消息 = %q, 应包含 %q", err.Error(), expectedMsg)
	}

	t.Logf("✓ 已关闭的writer正确拒绝写入")
}

// TestTXTWriter_DetailsOrder 测试 Details 字段顺序稳定性
//
// 验证：相同的 Details 输出应该总是相同的顺序（字母排序）
//
// Linus: "可预测性比性能更重要。用户需要能理解输出。"
func TestTXTWriter_DetailsOrder(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_order.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}
	defer writer.Close()

	// 创建包含多个 Details 字段的结果
	result := createTestResult(
		TypeVuln,
		"192.168.1.1",
		"VULNERABLE",
		map[string]interface{}{
			"zebra":    "last",   // z 开头
			"apple":    "first",  // a 开头
			"middle":   "mid",    // m 开头
			"banana":   "second", // b 开头
			"critical": true,     // c 开头
		},
	)

	// 多次写入相同数据
	for i := 0; i < 3; i++ {
		if err := writer.Write(result); err != nil {
			t.Fatalf("Write()失败: %v", err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close()失败: %v", err)
	}

	content := readFileContent(t, filePath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	// 验证：3行输出
	if len(lines) != 3 {
		t.Fatalf("期望3行输出，实际%d行", len(lines))
	}

	// 验证：所有行完全相同（顺序稳定）
	for i := 1; i < len(lines); i++ {
		if lines[i] != lines[0] {
			t.Errorf("第%d行与第1行不同:\n第1行: %s\n第%d行: %s",
				i+1, lines[0], i+1, lines[i])
		}
	}

	// 验证：Details 按字母顺序排列
	// 期望顺序：apple, banana, critical, middle, zebra
	expectedOrder := []string{"apple", "banana", "critical", "middle", "zebra"}
	output := lines[0]

	// 找到每个字段的位置
	positions := make(map[string]int)
	for _, key := range expectedOrder {
		pos := strings.Index(output, key)
		if pos == -1 {
			t.Errorf("输出缺少字段: %s", key)
		}
		positions[key] = pos
	}

	// 验证顺序
	for i := 1; i < len(expectedOrder); i++ {
		prev := expectedOrder[i-1]
		curr := expectedOrder[i]
		if positions[prev] >= positions[curr] {
			t.Errorf("字段顺序错误: %s (位置%d) 应该在 %s (位置%d) 之前",
				prev, positions[prev], curr, positions[curr])
		}
	}

	t.Logf("✓ Details 顺序稳定（字母排序）\n  输出: %s", lines[0])
}

// =============================================================================
// TXTWriter - 特殊字符测试（P0风险）
// =============================================================================

// TestTXTWriter_SpecialCharacters 测试特殊字符处理
//
// 验证：特殊字符不会破坏输出格式
// 风险：换行符会导致一条记录分成多行，制表符会影响格式对齐
//
// Linus: "特殊字符是最常见的攻击向量。不处理特殊字符的输出是安全漏洞。"
func TestTXTWriter_SpecialCharacters(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name           string
		target         string
		status         string
		details        map[string]interface{}
		shouldContain  []string // 必须包含的字符串
		shouldNotBreak bool     // 不应该破坏行结构
		description    string
	}{
		{
			name:   "目标包含换行符",
			target: "192.168.1.1\n:80",
			status: "OPEN",
			details: map[string]interface{}{
				"service": "http",
			},
			shouldContain:  []string{"192.168.1.1", ":80", "OPEN"},
			shouldNotBreak: true,
			description:    "换行符不应导致记录分成多行",
		},
		{
			name:   "状态包含制表符",
			target: "192.168.1.1:443",
			status: "OPEN\tSSL",
			details: map[string]interface{}{
				"protocol": "https",
			},
			shouldContain:  []string{"192.168.1.1:443", "OPEN", "SSL"},
			shouldNotBreak: true,
			description:    "制表符不应破坏格式",
		},
		{
			name:   "Details值包含特殊字符",
			target: "example.com",
			status: "VULNERABLE",
			details: map[string]interface{}{
				"payload": "'; DROP TABLE users--",
				"newline": "line1\nline2",
				"quote":   `test"value'mixed`,
			},
			shouldContain:  []string{"example.com", "VULNERABLE", "DROP TABLE"},
			shouldNotBreak: true,
			description:    "SQL注入和引号不应破坏输出",
		},
		{
			name:   "回车换行组合",
			target: "192.168.1.1",
			status: "test\r\nstatus",
			details: map[string]interface{}{
				"data": "value1\r\nvalue2",
			},
			shouldContain:  []string{"192.168.1.1", "test", "status"},
			shouldNotBreak: true,
			description:    "Windows风格换行不应破坏格式",
		},
		{
			name:   "Unicode和特殊符号",
			target: "测试目标.com",
			status: "成功✓",
			details: map[string]interface{}{
				"emoji":   "🔥💀",
				"chinese": "中文测试",
			},
			shouldContain:  []string{"测试目标.com", "成功", "中文测试"},
			shouldNotBreak: true,
			description:    "Unicode字符应该正常输出",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(dir, tt.name+".txt")
			writer, err := NewTXTWriter(filePath)
			if err != nil {
				t.Fatalf("创建writer失败: %v", err)
			}
			defer writer.Close()

			result := createTestResult(TypePort, tt.target, tt.status, tt.details)

			if err := writer.Write(result); err != nil {
				t.Fatalf("Write()失败: %v", err)
			}

			if err := writer.Close(); err != nil {
				t.Fatalf("Close()失败: %v", err)
			}

			content := readFileContent(t, filePath)

			// 验证：必须包含的字符串
			for _, s := range tt.shouldContain {
				if !strings.Contains(content, s) {
					t.Errorf("输出缺少字符串 %q\n%s\n实际输出: %s",
						s, tt.description, content)
				}
			}

			// 验证：不破坏行结构（应该只有一行，除了结尾换行）
			if tt.shouldNotBreak {
				lines := strings.Split(strings.TrimSpace(content), "\n")
				if len(lines) != 1 {
					t.Errorf("%s\n期望1行输出，实际%d行:\n%v",
						tt.description, len(lines), lines)
				}
			}

			// 验证：以换行符结尾
			if !strings.HasSuffix(content, "\n") {
				t.Error("输出应该以换行符结尾")
			}

			t.Logf("✓ %s\n  输出: %s", tt.description, strings.TrimSpace(content))
		})
	}
}

// TestTXTWriter_EmptyFields 测试空字段处理
//
// 验证：空字段不会导致格式错误
//
// Linus: "空值是特殊情况。处理不当会导致难以发现的bug。"
func TestTXTWriter_EmptyFields(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name   string
		target string
		status string
	}{
		{
			name:   "空目标",
			target: "",
			status: "UNKNOWN",
		},
		{
			name:   "空状态",
			target: "192.168.1.1",
			status: "",
		},
		{
			name:   "全空",
			target: "",
			status: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(dir, tt.name+".txt")
			writer, err := NewTXTWriter(filePath)
			if err != nil {
				t.Fatalf("创建writer失败: %v", err)
			}
			defer writer.Close()

			result := createTestResult(TypeHost, tt.target, tt.status, nil)

			if err := writer.Write(result); err != nil {
				t.Fatalf("Write()失败: %v", err)
			}

			if err := writer.Close(); err != nil {
				t.Fatalf("Close()失败: %v", err)
			}

			content := readFileContent(t, filePath)

			// 验证：应该有输出（即使字段为空）
			if content == "" {
				t.Error("空字段不应导致无输出")
			}

			// 验证：格式正确（包含时间和类型）
			if !strings.Contains(content, "2024-10-03 12:00:00") {
				t.Error("输出缺少时间字段")
			}
			if !strings.Contains(content, "HOST") {
				t.Error("输出缺少类型字段")
			}

			t.Logf("✓ %s 处理正确\n  输出: %s", tt.name, strings.TrimSpace(content))
		})
	}
}

// =============================================================================
// TXTWriter - 并发安全测试（P0风险）
// =============================================================================

// TestTXTWriter_ConcurrentWrite 测试并发写入安全性
//
// 验证：多个goroutine同时写入不会导致数据丢失或混乱
//
// Linus: "并发bug是最难复现的bug。必须用race detector + 高并发压力测试。"
func TestTXTWriter_ConcurrentWrite(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_concurrent.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}
	defer writer.Close()

	// 并发参数
	numGoroutines := 100
	writesPerGoroutine := 10
	totalWrites := numGoroutines * writesPerGoroutine

	// 使用WaitGroup等待所有goroutine完成
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// 错误收集（使用channel避免竞争）
	errChan := make(chan error, numGoroutines)

	// 启动多个goroutine并发写入
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; j < writesPerGoroutine; j++ {
				result := createTestResult(
					TypePort,
					fmt.Sprintf("192.168.1.%d:%d", id, j),
					"OPEN",
					map[string]interface{}{
						"goroutine": id,
						"sequence":  j,
					},
				)

				if err := writer.Write(result); err != nil {
					errChan <- fmt.Errorf("goroutine %d: %w", id, err)
					return
				}
			}
		}(i)
	}

	// 等待所有goroutine完成
	wg.Wait()
	close(errChan)

	// 检查是否有错误
	for err := range errChan {
		t.Errorf("并发写入错误: %v", err)
	}

	// 关闭writer
	if err := writer.Close(); err != nil {
		t.Fatalf("Close()失败: %v", err)
	}

	// 验证数据完整性
	content := readFileContent(t, filePath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	// 验证：行数正确（无数据丢失）
	if len(lines) != totalWrites {
		t.Errorf("期望%d行，实际%d行（数据丢失或重复）", totalWrites, len(lines))
	}

	// 验证：每行格式正确（无数据混乱）
	for i, line := range lines {
		if !strings.Contains(line, "[2024-10-03 12:00:00]") {
			t.Errorf("第%d行格式错误（缺少时间）: %s", i+1, line)
		}
		if !strings.Contains(line, "PORT") {
			t.Errorf("第%d行格式错误（缺少类型）: %s", i+1, line)
		}
		if !strings.Contains(line, "OPEN") {
			t.Errorf("第%d行格式错误（缺少状态）: %s", i+1, line)
		}
	}

	// 验证：无重复行（每个goroutine的输出应该唯一）
	lineSet := make(map[string]bool)
	duplicates := 0
	for _, line := range lines {
		if lineSet[line] {
			duplicates++
		}
		lineSet[line] = true
	}
	if duplicates > 0 {
		t.Errorf("发现%d行重复（数据覆盖）", duplicates)
	}

	t.Logf("✓ 并发写入测试通过（%d个goroutine，每个写入%d次，共%d条记录）",
		numGoroutines, writesPerGoroutine, totalWrites)
}

// TestTXTWriter_ConcurrentWriteAndClose 测试并发写入和关闭
//
// 验证：写入过程中关闭writer不会导致panic或数据损坏
//
// Linus: "关闭时的竞争是经典bug。必须优雅处理。"
func TestTXTWriter_ConcurrentWriteAndClose(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_write_close.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}

	// 启动多个goroutine持续写入
	numGoroutines := 50
	stopChan := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	writeCount := 0
	errorCount := 0
	var countMu sync.Mutex

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; ; j++ {
				select {
				case <-stopChan:
					return
				default:
					result := createTestResult(
						TypeHost,
						fmt.Sprintf("192.168.%d.%d", id, j),
						"ALIVE",
						nil,
					)

					err := writer.Write(result)
					countMu.Lock()
					if err != nil {
						// 关闭后的写入错误是预期的
						if strings.Contains(err.Error(), "writer is closed") {
							errorCount++
						} else {
							t.Errorf("意外错误: %v", err)
						}
					} else {
						writeCount++
					}
					countMu.Unlock()

					// 短暂休眠，让其他goroutine有机会执行
					time.Sleep(time.Microsecond)
				}
			}
		}(i)
	}

	// 让写入goroutine运行一小段时间
	time.Sleep(50 * time.Millisecond)

	// 关闭writer（此时仍有goroutine在写入）
	closeErr := writer.Close()
	if closeErr != nil {
		t.Errorf("Close()失败: %v", closeErr)
	}

	// 停止所有写入goroutine
	close(stopChan)
	wg.Wait()

	// 验证：有成功写入的记录
	if writeCount == 0 {
		t.Error("没有成功写入任何记录")
	}

	// 验证：关闭后的写入正确返回错误
	if errorCount == 0 {
		t.Error("关闭后的写入应该返回错误")
	}

	// 验证：文件内容完整
	content := readFileContent(t, filePath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	if len(lines) == 0 {
		t.Fatal("文件内容为空")
	}

	// 验证：每行格式正确
	for i, line := range lines {
		if !strings.Contains(line, "[2024-10-03 12:00:00]") {
			t.Errorf("第%d行格式错误: %s", i+1, line)
			break
		}
	}

	t.Logf("✓ 并发写入和关闭测试通过")
	t.Logf("  成功写入: %d条", writeCount)
	t.Logf("  错误拒绝: %d次", errorCount)
	t.Logf("  文件记录: %d行", len(lines))
}

// TestTXTWriter_RaceDetector 测试race detector
//
// 运行: go test -race -run TestTXTWriter_RaceDetector
//
// Linus: "race detector能发现人眼看不到的bug。必用。"
func TestTXTWriter_RaceDetector(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_race.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("创建writer失败: %v", err)
	}
	defer writer.Close()

	// 混合操作：写入、刷新、获取格式
	var wg sync.WaitGroup
	wg.Add(3)

	// Goroutine 1: 持续写入
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			result := createTestResult(
				TypePort,
				fmt.Sprintf("192.168.1.%d:80", i),
				"OPEN",
				map[string]interface{}{"index": i},
			)
			writer.Write(result)
		}
	}()

	// Goroutine 2: 持续刷新
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			writer.Flush()
			time.Sleep(time.Microsecond)
		}
	}()

	// Goroutine 3: 持续读取格式（测试closed字段）
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = writer.GetFormat()
			time.Sleep(time.Microsecond)
		}
	}()

	wg.Wait()

	t.Logf("✓ Race detector 测试通过（运行 go test -race 验证）")
}

// =============================================================================
// JSONWriter - 基础功能测试
// =============================================================================

// TestJSONWriter_BasicWrite 测试JSON基础写入
func TestJSONWriter_BasicWrite(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.json")

	writer, err := NewJSONWriter(filePath)
	if err != nil {
		t.Fatalf("创建JSONWriter失败: %v", err)
	}
	defer writer.Close()

	// 写入头部
	if err := writer.WriteHeader(); err != nil {
		t.Fatalf("写入头部失败: %v", err)
	}

	// 写入一条结果
	result := createTestResult(TypePort, "192.168.1.1:80", "OPEN", nil)
	if err := writer.Write(result); err != nil {
		t.Fatalf("写入结果失败: %v", err)
	}

	// 关闭文件
	if err := writer.Close(); err != nil {
		t.Fatalf("关闭writer失败: %v", err)
	}

	// 验证文件内容
	content := readFileContent(t, filePath)

	// 检查JSON数组格式
	if !strings.HasPrefix(content, "[") {
		t.Error("JSON文件应该以'['开头")
	}
	if !strings.HasSuffix(strings.TrimSpace(content), "]") {
		t.Error("JSON文件应该以']'结尾")
	}

	// 检查包含关键字段
	if !strings.Contains(content, "192.168.1.1:80") {
		t.Error("输出应该包含target")
	}
	if !strings.Contains(content, "OPEN") {
		t.Error("输出应该包含status")
	}

	t.Logf("✓ JSON基础写入测试通过")
}

// TestJSONWriter_MultipleWrites 测试JSON多条记录写入
func TestJSONWriter_MultipleWrites(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.json")

	writer, err := NewJSONWriter(filePath)
	if err != nil {
		t.Fatalf("创建JSONWriter失败: %v", err)
	}
	defer writer.Close()

	writer.WriteHeader()

	// 写入3条记录
	for i := 1; i <= 3; i++ {
		result := createTestResult(
			TypePort,
			fmt.Sprintf("192.168.1.%d:80", i),
			"OPEN",
			map[string]interface{}{"index": i},
		)
		if err := writer.Write(result); err != nil {
			t.Fatalf("写入第%d条记录失败: %v", i, err)
		}
	}

	writer.Close()

	content := readFileContent(t, filePath)

	// 验证包含所有记录
	for i := 1; i <= 3; i++ {
		target := fmt.Sprintf("192.168.1.%d:80", i)
		if !strings.Contains(content, target) {
			t.Errorf("输出缺少第%d条记录: %s", i, target)
		}
	}

	// 验证逗号分隔（3条记录应该有2个对象间的逗号）
	commaCount := strings.Count(content, "},")
	if commaCount < 2 {
		t.Error("多条JSON记录之间应该用逗号分隔")
	}

	t.Logf("✓ JSON多条记录写入测试通过")
}

// TestJSONWriter_ErrorHandling 测试JSON错误处理
func TestJSONWriter_ErrorHandling(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.json")

		writer, _ := NewJSONWriter(filePath)
		defer writer.Close()

		writer.WriteHeader()

		// nil result应该返回错误
		err := writer.Write(nil)
		if err == nil {
			t.Error("nil result应该返回错误")
		}
		if !strings.Contains(err.Error(), "cannot be nil") {
			t.Errorf("错误信息不符合预期: %v", err)
		}
	})

	t.Run("closed writer", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.json")

		writer, _ := NewJSONWriter(filePath)
		writer.Close()

		// 关闭后写入应该返回错误
		result := createTestResult(TypePort, "test", "test", nil)
		err := writer.Write(result)
		if err == nil {
			t.Error("关闭后写入应该返回错误")
		}
	})
}

// =============================================================================
// CSVWriter - 基础功能测试
// =============================================================================

// TestCSVWriter_BasicWrite 测试CSV基础写入
func TestCSVWriter_BasicWrite(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, err := NewCSVWriter(filePath)
	if err != nil {
		t.Fatalf("创建CSVWriter失败: %v", err)
	}
	defer writer.Close()

	// 写入头部
	if err := writer.WriteHeader(); err != nil {
		t.Fatalf("写入头部失败: %v", err)
	}

	// 写入一条结果
	result := createTestResult(TypePort, "192.168.1.1:80", "OPEN", nil)
	if err := writer.Write(result); err != nil {
		t.Fatalf("写入结果失败: %v", err)
	}

	// 关闭文件
	if err := writer.Close(); err != nil {
		t.Fatalf("关闭writer失败: %v", err)
	}

	// 验证文件内容
	content := readFileContent(t, filePath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	if len(lines) < 2 {
		t.Fatalf("CSV文件应该至少有2行（头部+数据），实际%d行", len(lines))
	}

	// 验证头部
	header := lines[0]
	expectedHeaders := []string{"Time", "Type", "Target", "Status", "Details"}
	for _, h := range expectedHeaders {
		if !strings.Contains(header, h) {
			t.Errorf("CSV头部缺少字段: %s", h)
		}
	}

	// 验证数据行
	dataLine := lines[1]
	if !strings.Contains(dataLine, "192.168.1.1:80") {
		t.Error("数据行应该包含target")
	}
	if !strings.Contains(dataLine, "OPEN") {
		t.Error("数据行应该包含status")
	}

	t.Logf("✓ CSV基础写入测试通过")
}

// TestCSVWriter_MultipleWrites 测试CSV多条记录写入
func TestCSVWriter_MultipleWrites(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, err := NewCSVWriter(filePath)
	if err != nil {
		t.Fatalf("创建CSVWriter失败: %v", err)
	}
	defer writer.Close()

	writer.WriteHeader()

	// 写入5条记录
	for i := 1; i <= 5; i++ {
		result := createTestResult(
			TypePort,
			fmt.Sprintf("192.168.1.%d:80", i),
			"OPEN",
			map[string]interface{}{
				"service": "http",
				"index":   i,
			},
		)
		if err := writer.Write(result); err != nil {
			t.Fatalf("写入第%d条记录失败: %v", i, err)
		}
	}

	writer.Close()

	content := readFileContent(t, filePath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	// 头部 + 5条数据 = 6行
	if len(lines) != 6 {
		t.Errorf("CSV文件应该有6行（1头部+5数据），实际%d行", len(lines))
	}

	// 验证每条记录都存在
	for i := 1; i <= 5; i++ {
		target := fmt.Sprintf("192.168.1.%d:80", i)
		found := false
		for _, line := range lines[1:] {
			if strings.Contains(line, target) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("CSV文件缺少第%d条记录: %s", i, target)
		}
	}

	t.Logf("✓ CSV多条记录写入测试通过")
}

// TestCSVWriter_ErrorHandling 测试CSV错误处理
func TestCSVWriter_ErrorHandling(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.csv")

		writer, _ := NewCSVWriter(filePath)
		defer writer.Close()

		writer.WriteHeader()

		// nil result应该返回错误
		err := writer.Write(nil)
		if err == nil {
			t.Error("nil result应该返回错误")
		}
		if !strings.Contains(err.Error(), "cannot be nil") {
			t.Errorf("错误信息不符合预期: %v", err)
		}
	})

	t.Run("closed writer", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.csv")

		writer, _ := NewCSVWriter(filePath)
		writer.Close()

		// 关闭后写入应该返回错误
		result := createTestResult(TypePort, "test", "test", nil)
		err := writer.Write(result)
		if err == nil {
			t.Error("关闭后写入应该返回错误")
		}
	})
}

// TestCSVWriter_DetailsFormatting 测试CSV的Details字段格式化
func TestCSVWriter_DetailsFormatting(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, _ := NewCSVWriter(filePath)
	defer writer.Close()

	writer.WriteHeader()

	// 写入带复杂Details的记录
	result := createTestResult(
		TypePort,
		"192.168.1.1:80",
		"OPEN",
		map[string]interface{}{
			"service": "http",
			"version": "Apache/2.4",
			"banner":  "Welcome",
		},
	)
	writer.Write(result)
	writer.Close()

	content := readFileContent(t, filePath)

	// Details应该包含所有键值对
	if !strings.Contains(content, "service") {
		t.Error("Details应该包含service字段")
	}
	if !strings.Contains(content, "version") {
		t.Error("Details应该包含version字段")
	}
	if !strings.Contains(content, "banner") {
		t.Error("Details应该包含banner字段")
	}

	t.Logf("✓ CSV Details格式化测试通过")
}

// TestJSONWriter_FlushAndFormat 测试JSON的Flush和GetFormat
func TestJSONWriter_FlushAndFormat(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.json")

	writer, _ := NewJSONWriter(filePath)
	defer writer.Close()

	// 测试GetFormat
	if writer.GetFormat() != FormatJSON {
		t.Errorf("GetFormat应该返回FormatJSON，实际%v", writer.GetFormat())
	}

	writer.WriteHeader()
	writer.Write(createTestResult(TypePort, "test", "test", nil))

	// 测试Flush
	if err := writer.Flush(); err != nil {
		t.Errorf("Flush失败: %v", err)
	}

	// 关闭后Flush应该不报错（已经关闭）
	writer.Close()
	if err := writer.Flush(); err != nil {
		t.Errorf("关闭后Flush应该不报错: %v", err)
	}

	t.Logf("✓ JSON Flush和GetFormat测试通过")
}

// TestCSVWriter_FlushAndFormat 测试CSV的Flush和GetFormat
func TestCSVWriter_FlushAndFormat(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, _ := NewCSVWriter(filePath)
	defer writer.Close()

	// 测试GetFormat
	if writer.GetFormat() != FormatCSV {
		t.Errorf("GetFormat应该返回FormatCSV，实际%v", writer.GetFormat())
	}

	writer.WriteHeader()
	writer.Write(createTestResult(TypePort, "test", "test", nil))

	// 测试Flush
	if err := writer.Flush(); err != nil {
		t.Errorf("Flush失败: %v", err)
	}

	// 关闭后Flush应该不报错（已经关闭）
	writer.Close()
	if err := writer.Flush(); err != nil {
		t.Errorf("关闭后Flush应该不报错: %v", err)
	}

	t.Logf("✓ CSV Flush和GetFormat测试通过")
}

// =============================================================================
// Manager - 输出管理器测试
// =============================================================================

// TestNewManager_Success 测试Manager创建成功
func TestNewManager_Success(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name   string
		format OutputFormat
	}{
		{"TXT格式", FormatTXT},
		{"JSON格式", FormatJSON},
		{"CSV格式", FormatCSV},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &ManagerConfig{
				OutputPath: filepath.Join(dir, "test."+string(tt.format)),
				Format:     tt.format,
			}

			manager, err := NewManager(config)
			if err != nil {
				t.Fatalf("NewManager失败: %v", err)
			}
			defer manager.Close()

			if manager == nil {
				t.Fatal("Manager不应为nil")
			}

			t.Logf("✓ %s Manager创建成功", tt.name)
		})
	}
}

// TestNewManager_NilConfig 测试nil配置
func TestNewManager_NilConfig(t *testing.T) {
	_, err := NewManager(nil)
	if err == nil {
		t.Error("nil配置应该返回错误")
	}

	if !strings.Contains(err.Error(), "cannot be nil") {
		t.Errorf("错误信息不符合预期: %v", err)
	}

	t.Logf("✓ nil配置正确返回错误")
}

// TestNewManager_InvalidFormat 测试无效格式
func TestNewManager_InvalidFormat(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.invalid"),
		Format:     OutputFormat("invalid"),
	}

	_, err := NewManager(config)
	if err == nil {
		t.Error("无效格式应该返回错误")
	}

	if !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("错误信息不符合预期: %v", err)
	}

	t.Logf("✓ 无效格式正确返回错误")
}

// TestManager_SaveResult 测试保存结果
func TestManager_SaveResult(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager失败: %v", err)
	}
	defer manager.Close()

	// 保存一条结果
	result := createTestResult(TypePort, "192.168.1.1:80", "OPEN", nil)
	if err := manager.SaveResult(result); err != nil {
		t.Fatalf("SaveResult失败: %v", err)
	}

	// 保存多条结果
	for i := 1; i <= 5; i++ {
		result := createTestResult(
			TypePort,
			fmt.Sprintf("192.168.1.%d:80", i),
			"OPEN",
			nil,
		)
		if err := manager.SaveResult(result); err != nil {
			t.Fatalf("第%d次SaveResult失败: %v", i, err)
		}
	}

	manager.Close()

	// 验证文件内容
	content := readFileContent(t, config.OutputPath)
	if len(content) == 0 {
		t.Error("输出文件为空")
	}

	// 应该包含6条记录
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) != 6 {
		t.Errorf("应该有6条记录，实际%d条", len(lines))
	}

	t.Logf("✓ SaveResult测试通过（保存6条记录）")
}

// TestManager_SaveNilResult 测试保存nil结果
func TestManager_SaveNilResult(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager失败: %v", err)
	}
	defer manager.Close()

	// 保存nil结果应该返回错误
	err = manager.SaveResult(nil)
	if err == nil {
		t.Error("保存nil结果应该返回错误")
	}

	if !strings.Contains(err.Error(), "cannot be nil") {
		t.Errorf("错误信息不符合预期: %v", err)
	}

	t.Logf("✓ nil结果正确返回错误")
}

// TestManager_Flush 测试Flush
func TestManager_Flush(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager失败: %v", err)
	}
	defer manager.Close()

	// 写入数据
	result := createTestResult(TypePort, "test", "test", nil)
	manager.SaveResult(result)

	// Flush应该成功
	if err := manager.Flush(); err != nil {
		t.Errorf("Flush失败: %v", err)
	}

	t.Logf("✓ Flush测试通过")
}

// TestManager_Close 测试Close
func TestManager_Close(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager失败: %v", err)
	}

	// 第一次Close应该成功
	if closeErr := manager.Close(); closeErr != nil {
		t.Errorf("第一次Close失败: %v", closeErr)
	}

	// 第二次Close应该也成功（幂等性）
	if closeErr := manager.Close(); closeErr != nil {
		t.Errorf("第二次Close失败: %v", closeErr)
	}

	// Close后Save应该返回错误
	result := createTestResult(TypePort, "test", "test", nil)
	err = manager.SaveResult(result)
	if err == nil {
		t.Error("Close后Save应该返回错误")
	}

	// Close后Flush应该返回错误
	err = manager.Flush()
	if err == nil {
		t.Error("Close后Flush应该返回错误")
	}

	t.Logf("✓ Close测试通过")
}

// TestManager_ConcurrentSave 测试并发保存
func TestManager_ConcurrentSave(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager失败: %v", err)
	}
	defer manager.Close()

	numGoroutines := 10
	savesPerGoroutine := 10

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; j < savesPerGoroutine; j++ {
				result := createTestResult(
					TypePort,
					fmt.Sprintf("192.168.%d.%d:80", id, j),
					"OPEN",
					nil,
				)
				manager.SaveResult(result)
			}
		}(i)
	}

	wg.Wait()
	manager.Close()

	// 验证文件内容
	content := readFileContent(t, config.OutputPath)
	lines := strings.Split(strings.TrimSpace(content), "\n")

	// 应该有100条记录
	if len(lines) != 100 {
		t.Errorf("应该有100条记录，实际%d条", len(lines))
	}

	t.Logf("✓ 并发保存测试通过（%d个goroutine，共%d条记录）",
		numGoroutines, numGoroutines*savesPerGoroutine)
}
