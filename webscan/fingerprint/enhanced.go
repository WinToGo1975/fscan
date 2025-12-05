package fingerprint

import (
	"crypto/md5" //nolint:gosec
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed web_fingerprint_v4.json
var fingerprintHubData []byte

// EnhancedFingerprint FingerprintHub增强指纹结构
type EnhancedFingerprint struct {
	ID   string `json:"id"`
	Info struct {
		Name     string            `json:"name"`
		Author   string            `json:"author"`
		Tags     string            `json:"tags"`
		Severity string            `json:"severity"`
		Metadata map[string]interface{} `json:"metadata"`
	} `json:"info"`
	HTTP []struct {
		Method   string   `json:"method"`
		Path     []string `json:"path"`
		Matchers []struct {
			Type            string   `json:"type"`
			Words           []string `json:"words"`
			Regex           []string `json:"regex"`
			Hash            []string `json:"hash"` // favicon hash
			Part            string   `json:"part"` // header, body
			CaseInsensitive bool     `json:"case-insensitive"`
			Condition       string   `json:"condition"` // and, or
		} `json:"matchers"`
	} `json:"http"`
}

// EnhancedFingerprintDB 增强指纹数据库
type EnhancedFingerprintDB struct {
	Fingerprints []*EnhancedFingerprint
	// 预编译的正则表达式缓存
	regexCache map[string]*regexp.Regexp
}

var enhancedDB *EnhancedFingerprintDB

// LoadEnhancedFingerprints 加载增强指纹库
func LoadEnhancedFingerprints() error {
	var fps []*EnhancedFingerprint
	if err := json.Unmarshal(fingerprintHubData, &fps); err != nil {
		return fmt.Errorf("解析增强指纹库失败: %w", err)
	}

	enhancedDB = &EnhancedFingerprintDB{
		Fingerprints: fps,
		regexCache:   make(map[string]*regexp.Regexp),
	}

	return nil
}

// MatchEnhancedFingerprints 匹配增强指纹
func MatchEnhancedFingerprints(body []byte, headers string, faviconHash string) []string {
	if enhancedDB == nil {
		// 首次调用时加载
		if err := LoadEnhancedFingerprints(); err != nil {
			return nil
		}
	}

	var matched []string
	bodyStr := string(body)

	for _, fp := range enhancedDB.Fingerprints {
		if len(fp.HTTP) == 0 {
			continue
		}

		// 只检查第一个HTTP规则（主要用于首页检测）
		httpRule := fp.HTTP[0]

		for _, matcher := range httpRule.Matchers {
			if matchMatcher(matcher, bodyStr, headers, faviconHash, enhancedDB.regexCache) {
				matched = append(matched, fp.Info.Name)
				break
			}
		}
	}

	return matched
}

// matchMatcher 匹配单个matcher
func matchMatcher(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, body, headers, faviconHash string, regexCache map[string]*regexp.Regexp) bool {

	switch matcher.Type {
	case "word":
		return matchWords(matcher, body, headers)
	case "regex":
		return matchRegex(matcher, body, headers, regexCache)
	case "favicon":
		return matchFavicon(matcher, faviconHash)
	default:
		return false
	}
}

// matchWords 匹配关键词
func matchWords(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, body, headers string) bool {

	// 确定匹配目标
	target := body
	if matcher.Part == "header" {
		target = headers
	}

	if matcher.CaseInsensitive {
		target = strings.ToLower(target)
	}

	// 默认condition为or
	isAnd := matcher.Condition == "and"
	matchCount := 0

	for _, word := range matcher.Words {
		searchWord := word
		if matcher.CaseInsensitive {
			searchWord = strings.ToLower(word)
		}

		if strings.Contains(target, searchWord) {
			if !isAnd {
				// OR条件：匹配任一即可
				return true
			}
			matchCount++
		} else if isAnd {
			// AND条件：任一不匹配即失败
			return false
		}
	}

	// AND条件：全部匹配
	return isAnd && matchCount == len(matcher.Words)
}

// matchRegex 匹配正则表达式
func matchRegex(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, body, headers string, regexCache map[string]*regexp.Regexp) bool {

	// 确定匹配目标
	target := body
	if matcher.Part == "header" {
		target = headers
	}

	// 默认condition为or
	isAnd := matcher.Condition == "and"

	for _, pattern := range matcher.Regex {
		// 从缓存获取或编译正则
		re, exists := regexCache[pattern]
		if !exists {
			var err error
			if matcher.CaseInsensitive {
				re, err = regexp.Compile("(?i)" + pattern)
			} else {
				re, err = regexp.Compile(pattern)
			}
			if err != nil {
				continue
			}
			regexCache[pattern] = re
		}

		if re.MatchString(target) {
			if !isAnd {
				return true
			}
		} else if isAnd {
			return false
		}
	}

	// AND条件需要全部匹配
	return isAnd && len(matcher.Regex) > 0
}

// matchFavicon 匹配favicon hash
func matchFavicon(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, faviconHash string) bool {

	if faviconHash == "" {
		return false
	}

	for _, hash := range matcher.Hash {
		if hash == faviconHash {
			return true
		}
	}

	return false
}

// CalculateFaviconHash 计算favicon的hash (使用mmh3算法的简化版)
func CalculateFaviconHash(data []byte) string {
	if len(data) == 0 {
		return ""
	}

	// 使用MD5作为简化实现（正式版应该用mmh3）
	//nolint:gosec
	hash := md5.Sum(data)
	return fmt.Sprintf("%x", hash)
}
