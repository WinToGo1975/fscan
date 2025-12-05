package lib

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v2"
)

// PocFormat POC格式类型
type PocFormat string

const (
	FormatFscan   PocFormat = "fscan"   // fscan原生格式
	FormatNuclei  PocFormat = "nuclei"  // Nuclei格式
	FormatXray    PocFormat = "xray"    // xray格式（预留）
	FormatUnknown PocFormat = "unknown"
)

// UniversalPoc 通用POC接口 - 所有格式都要实现这个接口
type UniversalPoc interface {
	GetName() string           // 获取POC名称
	GetFormat() PocFormat      // 获取格式类型
	ToFscanPoc() (*Poc, error) // 转换为fscan内部格式
}

// DetectPocFormat 检测POC格式
// 根据YAML字段特征识别格式
func DetectPocFormat(data []byte) PocFormat {
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return FormatUnknown
	}

	// fscan格式特征：有 name + rules 字段
	if _, hasName := raw["name"]; hasName {
		if _, hasRules := raw["rules"]; hasRules {
			return FormatFscan
		}
		if _, hasGroups := raw["groups"]; hasGroups {
			return FormatFscan
		}
	}

	// Nuclei格式特征：有 id + info 字段
	if _, hasID := raw["id"]; hasID {
		if _, hasInfo := raw["info"]; hasInfo {
			return FormatNuclei
		}
	}

	// xray格式特征：有 name + transport 字段（预留）
	if _, hasName := raw["name"]; hasName {
		if _, hasTransport := raw["transport"]; hasTransport {
			return FormatXray
		}
	}

	return FormatUnknown
}

// LoadUniversalPoc 加载通用POC（自动识别格式）
func LoadUniversalPoc(filename string, data []byte) (UniversalPoc, error) {
	format := DetectPocFormat(data)

	switch format {
	case FormatFscan:
		return loadFscanPoc(data)
	case FormatNuclei:
		return loadNucleiPoc(data)
	case FormatXray:
		return nil, fmt.Errorf("xray格式暂不支持: %s", filename)
	default:
		return nil, fmt.Errorf("未知POC格式: %s", filename)
	}
}

// ============= fscan格式适配器 =============

// FscanPocAdapter fscan原生格式适配器
type FscanPocAdapter struct {
	*Poc
}

func loadFscanPoc(data []byte) (*FscanPocAdapter, error) {
	var poc Poc
	if err := yaml.Unmarshal(data, &poc); err != nil {
		return nil, fmt.Errorf("fscan格式解析失败: %w", err)
	}
	return &FscanPocAdapter{&poc}, nil
}

func (f *FscanPocAdapter) GetName() string {
	return f.Name
}

func (f *FscanPocAdapter) GetFormat() PocFormat {
	return FormatFscan
}

func (f *FscanPocAdapter) ToFscanPoc() (*Poc, error) {
	return f.Poc, nil
}

// ============= Nuclei格式适配器 =============

// NucleiPoc Nuclei模板结构（简化版，仅支持HTTP协议）
type NucleiPoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name        string   `yaml:"name"`
		Author      string   `yaml:"author"`
		Severity    string   `yaml:"severity"`
		Description string   `yaml:"description"`
		Reference   []string `yaml:"reference"`
	} `yaml:"info"`
	HTTP []struct {
		Method   string            `yaml:"method"`
		Path     []string          `yaml:"path"`
		Headers  map[string]string `yaml:"headers"`
		Body     string            `yaml:"body"`
		Matchers []struct {
			Type      string   `yaml:"type"`
			Words     []string `yaml:"words"`
			Status    []int    `yaml:"status"`
			Regex     []string `yaml:"regex"`
			Condition string   `yaml:"condition"`
			Part      string   `yaml:"part"`
		} `yaml:"matchers"`
		MatchersCondition string `yaml:"matchers-condition"`
	} `yaml:"http"`
}

// NucleiPocAdapter Nuclei格式适配器
type NucleiPocAdapter struct {
	*NucleiPoc
}

func loadNucleiPoc(data []byte) (*NucleiPocAdapter, error) {
	var poc NucleiPoc
	if err := yaml.Unmarshal(data, &poc); err != nil {
		return nil, fmt.Errorf("nuclei格式解析失败: %w", err)
	}
	return &NucleiPocAdapter{&poc}, nil
}

func (n *NucleiPocAdapter) GetName() string {
	if n.Info.Name != "" {
		return n.Info.Name
	}
	return n.ID
}

func (n *NucleiPocAdapter) GetFormat() PocFormat {
	return FormatNuclei
}

// ToFscanPoc 将Nuclei格式转换为fscan格式
func (n *NucleiPocAdapter) ToFscanPoc() (*Poc, error) {
	poc := &Poc{
		Name: n.GetName(),
		Detail: Detail{
			Author:      n.Info.Author,
			Description: n.Info.Description,
			Links:       n.Info.Reference,
		},
	}

	// 转换HTTP规则
	for _, httpReq := range n.HTTP {
		// Nuclei的method默认为GET
		method := httpReq.Method
		if method == "" {
			method = "GET"
		}

		// Nuclei支持多个path，需要为每个path创建一个rule
		paths := httpReq.Path
		if len(paths) == 0 {
			paths = []string{"{{BaseURL}}"}
		}

		for _, path := range paths {
			rule := Rules{
				Method:  method,
				Path:    path,
				Headers: httpReq.Headers,
				Body:    httpReq.Body,
			}

			// 转换matchers为expression
			if len(httpReq.Matchers) > 0 {
				expr := convertNucleiMatchers(httpReq.Matchers, httpReq.MatchersCondition)
				rule.Expression = expr
			} else {
				// 默认检查200状态码
				rule.Expression = "response.status == 200"
			}

			poc.Rules = append(poc.Rules, rule)
		}
	}

	if len(poc.Rules) == 0 {
		return nil, fmt.Errorf("nuclei模板没有有效的HTTP规则")
	}

	return poc, nil
}

// convertNucleiMatchers 转换Nuclei matchers为fscan expression
func convertNucleiMatchers(matchers []struct {
	Type      string   `yaml:"type"`
	Words     []string `yaml:"words"`
	Status    []int    `yaml:"status"`
	Regex     []string `yaml:"regex"`
	Condition string   `yaml:"condition"`
	Part      string   `yaml:"part"`
}, matchersCondition string) string {
	var conditions []string

	for _, m := range matchers {
		var matcherConds []string

		switch m.Type {
		case "word":
			for _, word := range m.Words {
				// 转义双引号
				escapedWord := strings.ReplaceAll(word, `"`, `\"`)
				matcherConds = append(matcherConds, fmt.Sprintf(`response.body.bcontains(b"%s")`, escapedWord))
			}
		case "status":
			for _, status := range m.Status {
				matcherConds = append(matcherConds, fmt.Sprintf("response.status == %d", status))
			}
		case "regex":
			for _, pattern := range m.Regex {
				// 简化处理：直接用bmatches
				escapedPattern := strings.ReplaceAll(pattern, `"`, `\"`)
				matcherConds = append(matcherConds, fmt.Sprintf(`response.body.bmatches(b"%s")`, escapedPattern))
			}
		case "dsl":
			// DSL类型暂不支持，使用默认匹配
			matcherConds = append(matcherConds, "response.status == 200")
		}

		// 单个matcher内的条件组合
		if len(matcherConds) > 0 {
			connector := " && "
			if m.Condition == "or" {
				connector = " || "
			}

			if len(matcherConds) == 1 {
				conditions = append(conditions, matcherConds[0])
			} else {
				combined := "(" + strings.Join(matcherConds, connector) + ")"
				conditions = append(conditions, combined)
			}
		}
	}

	// 默认返回
	if len(conditions) == 0 {
		return "response.status == 200"
	}
	if len(conditions) == 1 {
		return conditions[0]
	}

	// 多个matcher之间的条件组合
	connector := " && "
	if matchersCondition == "or" {
		connector = " || "
	}

	return strings.Join(conditions, connector)
}
