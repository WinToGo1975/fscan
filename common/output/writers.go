package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// =============================================================================
// 辅助函数
// =============================================================================

// sortStrings 对字符串切片排序（用于稳定输出）
func sortStrings(s []string) {
	sort.Strings(s)
}

// escapeControlChars 转义控制字符（防止破坏输出格式）
// 将换行、回车、制表符等转义为可见字符
func escapeControlChars(s string) string {
	replacer := strings.NewReplacer(
		"\r\n", "\\r\\n", // Windows 换行（必须在 \n 之前处理）
		"\n", "\\n",      // Unix 换行
		"\r", "\\r",      // 回车
		"\t", "\\t",      // 制表符
	)
	return replacer.Replace(s)
}

// TXTWriter 文本格式写入器
type TXTWriter struct {
	file   *os.File
	mu     sync.Mutex
	closed bool
}

// NewTXTWriter 创建文本写入器
func NewTXTWriter(filePath string) (*TXTWriter, error) {
	file, err := os.OpenFile(filePath, DefaultFileFlags, DefaultFilePermissions)
	if err != nil {
		return nil, fmt.Errorf("failed to create TXT file: %w", err)
	}

	return &TXTWriter{
		file: file,
	}, nil
}

// WriteHeader 写入头部（文本格式无需头部）
func (w *TXTWriter) WriteHeader() error {
	return nil
}

// Write 写入扫描结果
func (w *TXTWriter) Write(result *ScanResult) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	// 防御性检查：nil result 会导致 panic
	if result == nil {
		return fmt.Errorf("result cannot be nil")
	}

	// 转义 Target 和 Status 中的控制字符（防止破坏输出格式）
	target := escapeControlChars(result.Target)
	status := escapeControlChars(result.Status)

	// 格式化 Details 为键值对字符串（排序 key 以保证输出稳定）
	var details string
	if len(result.Details) > 0 {
		// 提取并排序 keys
		keys := make([]string, 0, len(result.Details))
		for key := range result.Details {
			keys = append(keys, key)
		}
		sortStrings(keys)

		// 按排序后的 key 构建输出（值也需要转义）
		var pairs []string
		for _, key := range keys {
			value := fmt.Sprintf("%v", result.Details[key])
			value = escapeControlChars(value)
			pairs = append(pairs, fmt.Sprintf("%s=%s", key, value))
		}
		details = " " + strings.Join(pairs, " ")
	}

	// 构建输出行
	line := fmt.Sprintf("[%s] %s %s %s%s\n",
		result.Time.Format("2006-01-02 15:04:05"),
		result.Type,
		target,
		status,
		details)

	if _, err := w.file.WriteString(line); err != nil {
		return err
	}

	// 立即刷盘，防止程序异常退出丢失数据
	return w.file.Sync()
}

// Flush 刷新写入器
func (w *TXTWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	return w.file.Sync()
}

// Close 关闭写入器
func (w *TXTWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	w.closed = true
	return w.file.Close()
}

// GetFormat 获取格式类型
func (w *TXTWriter) GetFormat() OutputFormat {
	return FormatTXT
}

// JSONWriter JSON格式写入器
type JSONWriter struct {
	file       *os.File
	mu         sync.Mutex
	closed     bool
	firstWrite bool
}

// NewJSONWriter 创建JSON写入器
func NewJSONWriter(filePath string) (*JSONWriter, error) {
	file, err := os.OpenFile(filePath, DefaultFileFlags, DefaultFilePermissions)
	if err != nil {
		return nil, fmt.Errorf("failed to create JSON file: %w", err)
	}

	return &JSONWriter{
		file:       file,
		firstWrite: true,
	}, nil
}

// WriteHeader 写入头部
func (w *JSONWriter) WriteHeader() error {
	_, err := w.file.WriteString("[\n")
	return err
}

// Write 写入扫描结果
func (w *JSONWriter) Write(result *ScanResult) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	// 防御性检查：nil result 会导致错误的输出
	if result == nil {
		return fmt.Errorf("result cannot be nil")
	}

	// 序列化对象
	data, err := json.MarshalIndent(result, JSONIndentPrefix, JSONIndentString)
	if err != nil {
		return err
	}

	// 如果不是第一个对象，写逗号
	if !w.firstWrite {
		if _, err := w.file.WriteString(",\n"); err != nil {
			return err
		}
	}
	w.firstWrite = false

	// 写入对象
	if _, err := w.file.Write(data); err != nil {
		return err
	}

	// 立即刷盘，防止程序异常退出丢失数据
	return w.file.Sync()
}

// Flush 刷新写入器
func (w *JSONWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	return w.file.Sync()
}

// Close 关闭写入器
func (w *JSONWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	// 写入结尾的 ]
	if _, err := w.file.WriteString("\n]\n"); err != nil {
		return err
	}

	w.closed = true
	return w.file.Close()
}

// GetFormat 获取格式类型
func (w *JSONWriter) GetFormat() OutputFormat {
	return FormatJSON
}

// CSVWriter CSV格式写入器
type CSVWriter struct {
	file      *os.File
	csvWriter *csv.Writer
	mu        sync.Mutex
	closed    bool
	headers   []string
}

// NewCSVWriter 创建CSV写入器
func NewCSVWriter(filePath string) (*CSVWriter, error) {
	file, err := os.OpenFile(filePath, DefaultFileFlags, DefaultFilePermissions)
	if err != nil {
		return nil, fmt.Errorf("failed to create CSV file: %w", err)
	}

	csvWriter := csv.NewWriter(file)

	return &CSVWriter{
		file:      file,
		csvWriter: csvWriter,
		headers:   []string{"Time", "Type", "Target", "Status", "Details"},
	}, nil
}

// WriteHeader 写入CSV头部
func (w *CSVWriter) WriteHeader() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	return w.csvWriter.Write(w.headers)
}

// Write 写入扫描结果
func (w *CSVWriter) Write(result *ScanResult) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	// 防御性检查：nil result 会导致 panic
	if result == nil {
		return fmt.Errorf("result cannot be nil")
	}

	// 格式化 Details 为字符串（排序 key 以保证输出稳定）
	var details string
	if len(result.Details) > 0 {
		// 提取并排序 keys
		keys := make([]string, 0, len(result.Details))
		for key := range result.Details {
			keys = append(keys, key)
		}
		sortStrings(keys)

		// 按排序后的 key 构建输出
		var pairs []string
		for _, key := range keys {
			pairs = append(pairs, fmt.Sprintf("%s=%v", key, result.Details[key]))
		}
		details = strings.Join(pairs, "; ")
	}

	record := []string{
		result.Time.Format(time.RFC3339),
		string(result.Type),
		result.Target,
		result.Status,
		details,
	}

	if err := w.csvWriter.Write(record); err != nil {
		return err
	}

	// CSV writer 有自己的缓冲，需要先 Flush
	w.csvWriter.Flush()
	if err := w.csvWriter.Error(); err != nil {
		return err
	}

	// 立即刷盘，防止程序异常退出丢失数据
	return w.file.Sync()
}

// Flush 刷新写入器
func (w *CSVWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	w.csvWriter.Flush()
	return w.csvWriter.Error()
}

// Close 关闭写入器
func (w *CSVWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	w.csvWriter.Flush()
	err := w.csvWriter.Error()
	if err != nil {
		return err
	}

	w.closed = true
	return w.file.Close()
}

// GetFormat 获取格式类型
func (w *CSVWriter) GetFormat() OutputFormat {
	return FormatCSV
}