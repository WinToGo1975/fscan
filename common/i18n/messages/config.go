package messages

/*
config.go - 配置相关消息

包含配置管理、验证、同步等相关的
国际化消息定义。
*/

// ConfigMessages 配置相关消息
var ConfigMessages = map[string]map[string]string{
	// ========================= 配置相关消息 =========================
	"config_sync_start": {
		LangZH: "开始同步配置",
		LangEN: "Starting configuration sync",
	},
	"config_sync_complete": {
		LangZH: "配置同步完成",
		LangEN: "Configuration sync completed",
	},
	"config_validation_start": {
		LangZH: "开始配置验证",
		LangEN: "Starting configuration validation",
	},
	"config_validation_complete": {
		LangZH: "配置验证完成",
		LangEN: "Configuration validation completed",
	},
	"config_invalid_scan_mode": {
		LangZH: "无效的扫描模式: %s",
		LangEN: "Invalid scan mode: %s",
	},
	"config_invalid_thread_num": {
		LangZH: "无效的线程数: %d",
		LangEN: "Invalid thread number: %d",
	},
	"config_invalid_timeout": {
		LangZH: "无效的超时时间: %v",
		LangEN: "Invalid timeout: %v",
	},
	"config_invalid_proxy": {
		LangZH: "无效的代理配置: %s",
		LangEN: "Invalid proxy configuration: %s",
	},
	"config_missing_required": {
		LangZH: "缺少必需的配置项: %s",
		LangEN: "Missing required configuration: %s",
	},
	"config_load_default": {
		LangZH: "加载默认配置",
		LangEN: "Loading default configuration",
	},
	"config_override_detected": {
		LangZH: "检测到配置覆盖: %s",
		LangEN: "Configuration override detected: %s",
	},
	"config_web_timeout_warning": {
		LangZH: "Web超时时间大于普通超时时间，可能导致不期望的行为",
		LangEN: "Web timeout is larger than normal timeout, may cause unexpected behavior",
	},

	// ========================= 验证相关消息 =========================
	"validation_start": {
		LangZH: "开始配置验证",
		LangEN: "Starting configuration validation",
	},
	"validation_complete": {
		LangZH: "配置验证完成",
		LangEN: "Configuration validation completed",
	},
	"validation_warning": {
		LangZH: "验证警告: %s",
		LangEN: "Validation warning: %s",
	},
	"validation_error": {
		LangZH: "验证错误: %s",
		LangEN: "Validation error: %s",
	},
}
