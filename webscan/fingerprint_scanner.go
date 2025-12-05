package WebScan

import (
	"crypto/md5" //nolint:gosec // G501: MD5用于内容指纹识别，非加密用途
	"fmt"
	"regexp"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/webscan/fingerprint"
)

// CheckDatas 存储HTTP响应的检查数据
type CheckDatas struct {
	Body    []byte // 响应体
	Headers string // 响应头
}

// InfoCheck 检查URL的指纹信息
func InfoCheck(URL string, CheckData *[]CheckDatas) []string {
	var matchedInfos []string

	// 遍历检查数据
	for _, data := range *CheckData {
		// 基础指纹库：正则规则匹配 (272条)
		matchedInfos = append(matchedInfos, matchByRegex(data)...)

		// 基础指纹库：MD5指纹匹配 (30条)
		if md5Name := matchByMd5(data.Body); md5Name != "" {
			matchedInfos = append(matchedInfos, md5Name)
		}

		// 增强指纹库：FingerprintHub (3139条)
		// 支持favicon hash、多种matcher类型、更丰富的匹配规则
		faviconHash := "" // TODO: 从favicon.ico获取
		enhanced := fingerprint.MatchEnhancedFingerprints(data.Body, data.Headers, faviconHash)
		matchedInfos = append(matchedInfos, enhanced...)
	}

	// 去重处理
	matchedInfos = removeDuplicateElement(matchedInfos)

	// 输出结果
	if len(matchedInfos) > 0 {
		result := fmt.Sprintf("发现指纹 目标: %-25v 指纹: %s", URL, matchedInfos)
		common.LogInfo(result)
	}

	return matchedInfos
}

// matchByRegex 使用正则规则匹配指纹
func matchByRegex(data CheckDatas) []string {
	var matched []string

	for _, rule := range fingerprint.RuleDatas {
		var isMatch bool
		var err error

		// 根据规则类型选择匹配内容
		switch rule.Type {
		case "code":
			isMatch, err = regexp.MatchString(rule.Rule, string(data.Body))
		default:
			isMatch, err = regexp.MatchString(rule.Rule, data.Headers)
		}

		if err != nil {
			common.LogError(fmt.Sprintf("规则匹配错误 [%s]: %v", rule.Name, err))
			continue
		}

		if isMatch {
			matched = append(matched, rule.Name)
		}
	}

	return matched
}

// matchByMd5 使用MD5指纹匹配
func matchByMd5(body []byte) string {
	//nolint:gosec // G401: MD5用于内容指纹，非加密用途
	contentMd5 := fmt.Sprintf("%x", md5.Sum(body))

	for _, md5Info := range fingerprint.Md5Datas {
		if contentMd5 == md5Info.Md5Str {
			return md5Info.Name
		}
	}

	return ""
}

// removeDuplicateElement 移除切片中的重复元素
func removeDuplicateElement(items []string) []string {
	// 预分配空间
	result := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))

	// 使用map去重
	for _, item := range items {
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}
