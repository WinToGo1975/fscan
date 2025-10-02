package messages

/*
error.go - 通用错误消息

包含通用错误、异常处理等相关的
国际化消息定义。
*/

// ErrorMessages 通用错误消息
var ErrorMessages = map[string]map[string]string{
	// ========================= 通用错误消息 =========================
	"error_occurred": {
		LangZH: "错误: %v",
		LangEN: "Error: %v",
	},
	"error_unknown": {
		LangZH: "未知错误",
		LangEN: "Unknown error",
	},
	"error_not_implemented": {
		LangZH: "功能未实现",
		LangEN: "Feature not implemented",
	},
	"error_permission_denied": {
		LangZH: "权限不足",
		LangEN: "Permission denied",
	},
	"error_resource_busy": {
		LangZH: "资源忙碌",
		LangEN: "Resource busy",
	},
}
