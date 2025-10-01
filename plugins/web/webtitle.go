package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
	"github.com/shadow1ng/fscan/core"
	"github.com/shadow1ng/fscan/webscan"
)

// WebTitlePlugin Web标题获取插件
type WebTitlePlugin struct {
	plugins.BasePlugin
}

// NewWebTitlePlugin 创建WebTitle插件
func NewWebTitlePlugin() *WebTitlePlugin {
	return &WebTitlePlugin{
		BasePlugin: plugins.NewBasePlugin("webtitle"),
	}
}


// Scan 执行WebTitle扫描
func (p *WebTitlePlugin) Scan(ctx context.Context, info *common.HostInfo) *WebScanResult {
	target := fmt.Sprintf("%s:%s", info.Host, info.Ports)
	
	title, status, server, err := p.getWebTitle(ctx, info)
	if err != nil {
		return &WebScanResult{
			Success: false,
			Error:   err,
		}
	}

	msg := fmt.Sprintf("WebTitle %s", target)
	if title != "" {
		msg += fmt.Sprintf(" [%s]", title)
	}
	if status != 0 {
		msg += fmt.Sprintf(" %d", status)
	}
	if server != "" {
		msg += fmt.Sprintf(" %s", server)
	}
	common.LogSuccess(msg)

	return &WebScanResult{
		Success: true,
		Title:   title,
		Status:  status,
		Server:  server,
	}
}


func (p *WebTitlePlugin) getWebTitle(ctx context.Context, info *common.HostInfo) (string, int, string, error) {
	// 智能协议检测
	protocol := p.detectProtocol(info)
	url := fmt.Sprintf("%s://%s:%s", protocol, info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(common.WebTimeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", 0, "", err
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, resp.Header.Get("Server"), err
	}

	title := p.extractTitle(string(body))

	// 执行指纹识别
	p.identifyFingerprints(info, url, body, resp.Header)

	return title, resp.StatusCode, resp.Header.Get("Server"), nil
}

// identifyFingerprints 识别指纹并存入缓存
func (p *WebTitlePlugin) identifyFingerprints(info *common.HostInfo, url string, body []byte, headers http.Header) {
	// 构造 CheckData
	checkData := []WebScan.CheckDatas{
		{
			Body:    body,
			Headers: p.formatHeaders(headers),
		},
	}

	// 调用指纹识别
	fingerprints := WebScan.InfoCheck(url, &checkData)

	// 存入缓存
	if len(fingerprints) > 0 {
		portInt, _ := strconv.Atoi(info.Ports)
		core.SetFingerprints(info.Host, portInt, fingerprints)
	}
}

// formatHeaders 将 HTTP Header 格式化为字符串
func (p *WebTitlePlugin) formatHeaders(headers http.Header) string {
	var builder strings.Builder
	for name, values := range headers {
		for _, value := range values {
			builder.WriteString(fmt.Sprintf("%s: %s\n", name, value))
		}
	}
	return builder.String()
}

// detectProtocol 智能检测HTTP/HTTPS协议（基于服务识别结果）
func (p *WebTitlePlugin) detectProtocol(info *common.HostInfo) string {
	host := info.Host
	port := info.Ports
	
	// 第一优先级：检查是否通过服务识别已确定协议
	if portInt, err := strconv.Atoi(port); err == nil {
		if serviceInfo, exists := core.GetWebServiceInfo(host, portInt); exists {
			serviceName := strings.ToLower(serviceInfo.Name)
			if strings.Contains(serviceName, "https") || strings.Contains(serviceName, "ssl") || 
			   strings.Contains(serviceName, "tls") {
				return "https"
			}
			if strings.Contains(serviceName, "http") {
				return "http"
			}
		}
	}
	
	// 第二优先级：已知的HTTPS端口
	if port == "443" || port == "8443" || port == "9443" {
		return "https"
	}
	
	// 其他情况优先尝试HTTP（更常见）
	return "http"
}

func (p *WebTitlePlugin) extractTitle(html string) string {
	titleRe := regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)
	matches := titleRe.FindStringSubmatch(html)
	
	if len(matches) > 1 {
		title := strings.TrimSpace(matches[1])
		title = regexp.MustCompile(`\s+`).ReplaceAllString(title, " ")
		
		if len(title) > 100 {
			title = title[:100] + "..."
		}
		
		if utf8.ValidString(title) {
			return title
		}
	}
	
	return ""
}

func init() {
	RegisterWebPlugin("webtitle", func() WebPlugin {
		return NewWebTitlePlugin()
	})
}
