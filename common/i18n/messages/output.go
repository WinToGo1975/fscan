package messages

/*
output.go - 输出相关消息

包含输出系统、文件保存、格式化等相关的
国际化消息定义。
*/

// OutputMessages 输出相关消息
var OutputMessages = map[string]map[string]string{
	// ========================= 输出系统消息 =========================
	"output_init_start": {
		LangZH: "初始化输出系统",
		LangEN: "Initializing output system",
	},
	"output_init_success": {
		LangZH: "输出系统初始化成功",
		LangEN: "Output system initialized successfully",
	},
	"output_init_failed": {
		LangZH: "输出系统初始化失败: %v",
		LangEN: "Failed to initialize output system: %v",
	},
	"output_format_invalid": {
		LangZH: "无效的输出格式: %s",
		LangEN: "Invalid output format: %s",
	},
	"output_path_empty": {
		LangZH: "输出路径为空",
		LangEN: "Output path is empty",
	},
	"output_not_init": {
		LangZH: "输出系统未初始化",
		LangEN: "Output system not initialized",
	},
	"output_saving_result": {
		LangZH: "保存扫描结果: %s -> %s",
		LangEN: "Saving scan result: %s -> %s",
	},
	"output_save_failed": {
		LangZH: "保存结果失败: %v",
		LangEN: "Failed to save result: %v",
	},
	"output_closing": {
		LangZH: "关闭输出系统",
		LangEN: "Closing output system",
	},
	"output_closed": {
		LangZH: "输出系统已关闭",
		LangEN: "Output system closed",
	},
	"output_close_failed": {
		LangZH: "关闭输出系统失败: %v",
		LangEN: "Failed to close output system: %v",
	},
	"output_config_nil": {
		LangZH: "配置不能为空",
		LangEN: "Configuration cannot be nil",
	},
	"output_unsupported_format": {
		LangZH: "不支持的输出格式: %s",
		LangEN: "Unsupported output format: %s",
	},
	"output_writer_init_failed": {
		LangZH: "初始化写入器失败: %v",
		LangEN: "Failed to initialize writer: %v",
	},
	"output_writer_closed": {
		LangZH: "写入器已关闭",
		LangEN: "Writer is closed",
	},
	"output_manager_not_init": {
		LangZH: "输出管理器未初始化",
		LangEN: "Output manager not initialized",
	},
	"output_manager_closed": {
		LangZH: "输出管理器已关闭",
		LangEN: "Output manager is closed",
	},
	"output_write_failed": {
		LangZH: "写入结果失败: %v",
		LangEN: "Failed to write result: %v",
	},
	"output_flush_failed": {
		LangZH: "刷新写入器失败: %v",
		LangEN: "Failed to flush writer: %v",
	},
	"output_create_file_failed": {
		LangZH: "创建%s文件失败: %v",
		LangEN: "Failed to create %s file: %v",
	},
	"output_write_header_failed": {
		LangZH: "写入CSV头部失败: %v",
		LangEN: "Failed to write CSV header: %v",
	},
	"output_open_file_failed": {
		LangZH: "打开CSV文件失败: %v",
		LangEN: "Failed to open CSV file: %v",
	},
	"output_read_file_failed": {
		LangZH: "读取CSV文件失败: %v",
		LangEN: "Failed to read CSV file: %v",
	},
	"output_parse_time_failed": {
		LangZH: "无法解析时间: %s",
		LangEN: "Failed to parse time: %s",
	},
}
