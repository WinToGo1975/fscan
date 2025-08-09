//go:build windows

package dcinfo

import (
	"context"
	"fmt"
	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins/base"
	"github.com/shadow1ng/fscan/plugins/local"
	"os/exec"
	"strings"
)

// DCInfoPlugin 域控信息收集插件
type DCInfoPlugin struct {
	*local.BaseLocalPlugin
	connector *DCInfoConnector
}

// DCInfoConnector 域控信息连接器
type DCInfoConnector struct {
	*local.BaseLocalConnector
	conn   *ldap.Conn
	baseDN string
}

// DomainConnection 域连接对象
type DomainConnection struct {
	*local.LocalConnection
	LDAPConn *ldap.Conn
	BaseDN   string
	Domain   string
}

// NewDCInfoPlugin 创建域控信息收集插件
func NewDCInfoPlugin() *DCInfoPlugin {
	metadata := &base.PluginMetadata{
		Name:        "dcinfo",
		Version:     "1.0.0",
		Author:      "fscan-team",
		Description: "Windows域控制器信息收集插件",
		Category:    "local",
		Tags:        []string{"local", "domain", "ldap", "windows"},
		Protocols:   []string{"local"},
	}
	
	connector := NewDCInfoConnector()
	plugin := &DCInfoPlugin{
		BaseLocalPlugin: local.NewBaseLocalPlugin(metadata, connector),
		connector:       connector,
	}
	
	// 仅支持Windows平台
	plugin.SetPlatformSupport([]string{"windows"})
	// 需要域环境权限
	plugin.SetRequiresPrivileges(false) // 使用当前用户凭据
	
	return plugin
}

// Scan 重写扫描方法以确保调用正确的ScanLocal实现
func (p *DCInfoPlugin) Scan(ctx context.Context, info *common.HostInfo) (*base.ScanResult, error) {
	return p.ScanLocal(ctx, info)
}

// NewDCInfoConnector 创建域控信息连接器
func NewDCInfoConnector() *DCInfoConnector {
	baseConnector, _ := local.NewBaseLocalConnector()
	
	return &DCInfoConnector{
		BaseLocalConnector: baseConnector,
	}
}

// Connect 建立域控连接
func (c *DCInfoConnector) Connect(ctx context.Context, info *common.HostInfo) (interface{}, error) {
	// 先建立基础本地连接
	localConn, err := c.BaseLocalConnector.Connect(ctx, info)
	if err != nil {
		return nil, err
	}
	
	baseConn := localConn.(*local.LocalConnection)
	
	// 获取域控制器地址
	dcHost, domain, err := c.getDomainController()
	if err != nil {
		return nil, fmt.Errorf("获取域控制器失败: %v", err)
	}
	
	// 建立LDAP连接
	ldapConn, baseDN, err := c.connectToLDAP(dcHost, domain)
	if err != nil {
		return nil, fmt.Errorf("LDAP连接失败: %v", err)
	}
	
	domainConn := &DomainConnection{
		LocalConnection: baseConn,
		LDAPConn:       ldapConn,
		BaseDN:         baseDN,
		Domain:         domain,
	}
	
	return domainConn, nil
}

// Close 关闭域控连接
func (c *DCInfoConnector) Close(conn interface{}) error {
	if domainConn, ok := conn.(*DomainConnection); ok {
		if domainConn.LDAPConn != nil {
			domainConn.LDAPConn.Close()
		}
	}
	return c.BaseLocalConnector.Close(conn)
}

// getDomainController 获取域控制器地址
func (c *DCInfoConnector) getDomainController() (string, string, error) {
	common.LogDebug("开始查询域控制器地址...")
	
	// 使用wmic获取域名
	cmd := exec.Command("wmic", "computersystem", "get", "domain")
	output, err := cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("获取域名失败: %v", err)
	}
	
	lines := strings.Split(string(output), "\n")
	if len(lines) < 2 {
		return "", "", fmt.Errorf("未找到域名")
	}
	
	domain := strings.TrimSpace(lines[1])
	if domain == "" || domain == "WORKGROUP" {
		return "", "", fmt.Errorf("当前机器未加入域")
	}
	
	common.LogDebug(fmt.Sprintf("获取到域名: %s", domain))
	
	// 使用nslookup查询域控制器
	cmd = exec.Command("nslookup", "-type=SRV", fmt.Sprintf("_ldap._tcp.dc._msdcs.%s", domain))
	output, err = cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("查询域控制器失败: %v", err)
	}
	
	// 解析nslookup输出
	lines = strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, "svr hostname") {
			parts := strings.Split(line, "=")
			if len(parts) > 1 {
				dcHost := strings.TrimSpace(parts[1])
				dcHost = strings.TrimSuffix(dcHost, ".")
				common.LogSuccess(fmt.Sprintf("找到域控制器: %s", dcHost))
				return dcHost, domain, nil
			}
		}
	}
	
	// 备选方案：使用域名直接构造
	dcHost := fmt.Sprintf("dc.%s", domain)
	return dcHost, domain, nil
}

// connectToLDAP 连接到LDAP服务器
func (c *DCInfoConnector) connectToLDAP(dcHost, domain string) (*ldap.Conn, string, error) {
	// 创建SSPI客户端
	ldapClient, err := gssapi.NewSSPIClient()
	if err != nil {
		return nil, "", fmt.Errorf("创建SSPI客户端失败: %v", err)
	}
	defer ldapClient.Close()
	
	// 创建LDAP连接
	conn, err := ldap.DialURL(fmt.Sprintf("ldap://%s:389", dcHost))
	if err != nil {
		return nil, "", fmt.Errorf("LDAP连接失败: %v", err)
	}
	
	// 使用GSSAPI进行绑定
	err = conn.GSSAPIBind(ldapClient, fmt.Sprintf("ldap/%s", dcHost), "")
	if err != nil {
		conn.Close()
		return nil, "", fmt.Errorf("GSSAPI绑定失败: %v", err)
	}
	
	// 获取BaseDN
	baseDN, err := c.getBaseDN(conn, domain)
	if err != nil {
		conn.Close()
		return nil, "", err
	}
	
	return conn, baseDN, nil
}

// getBaseDN 获取BaseDN
func (c *DCInfoConnector) getBaseDN(conn *ldap.Conn, domain string) (string, error) {
	searchRequest := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(objectClass=*)",
		[]string{"defaultNamingContext"},
		nil,
	)
	
	result, err := conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("获取defaultNamingContext失败: %v", err)
	}
	
	if len(result.Entries) == 0 {
		// 备选方案：从域名构造BaseDN
		parts := strings.Split(domain, ".")
		var dn []string
		for _, part := range parts {
			dn = append(dn, fmt.Sprintf("DC=%s", part))
		}
		return strings.Join(dn, ","), nil
	}
	
	baseDN := result.Entries[0].GetAttributeValue("defaultNamingContext")
	if baseDN == "" {
		return "", fmt.Errorf("获取BaseDN失败")
	}
	
	return baseDN, nil
}

// ScanLocal 执行域控信息扫描
func (p *DCInfoPlugin) ScanLocal(ctx context.Context, info *common.HostInfo) (*base.ScanResult, error) {
	common.LogBase("开始域控制器信息收集...")
	
	// 建立域控连接
	conn, err := p.connector.Connect(ctx, info)
	if err != nil {
		return &base.ScanResult{
			Success: false,
			Error:   fmt.Errorf("域控连接失败: %v", err),
		}, nil
	}
	defer p.connector.Close(conn)
	
	domainConn := conn.(*DomainConnection)
	
	// 收集域信息
	domainData := make(map[string]interface{})
	
	// 获取特殊计算机
	if specialComputers, err := p.getSpecialComputers(domainConn); err == nil {
		domainData["special_computers"] = specialComputers
	}
	
	// 获取域用户
	if users, err := p.getDomainUsers(domainConn); err == nil {
		domainData["domain_users"] = users
	}
	
	// 获取域管理员
	if admins, err := p.getDomainAdmins(domainConn); err == nil {
		domainData["domain_admins"] = admins
	}
	
	// 获取计算机信息
	if computers, err := p.getComputers(domainConn); err == nil {
		domainData["computers"] = computers
	}
	
	result := &base.ScanResult{
		Success: len(domainData) > 0,
		Service: "DCInfo",
		Banner:  fmt.Sprintf("域: %s", domainConn.Domain),
		Extra:   domainData,
	}
	
	common.LogSuccess("域控制器信息收集完成")
	return result, nil
}

// getSpecialComputers 获取特殊计算机
func (p *DCInfoPlugin) getSpecialComputers(conn *DomainConnection) (map[string][]string, error) {
	results := make(map[string][]string)
	
	// 获取域控制器
	dcQuery := ldap.NewSearchRequest(
		conn.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
		[]string{"cn"},
		nil,
	)
	
	if sr, err := conn.LDAPConn.SearchWithPaging(dcQuery, 10000); err == nil {
		var dcs []string
		for _, entry := range sr.Entries {
			if name := entry.GetAttributeValue("cn"); name != "" {
				dcs = append(dcs, name)
			}
		}
		if len(dcs) > 0 {
			results["域控制器"] = dcs
			common.LogSuccess(fmt.Sprintf("发现 %d 个域控制器", len(dcs)))
		}
	}
	
	return results, nil
}

// getDomainUsers 获取域用户
func (p *DCInfoPlugin) getDomainUsers(conn *DomainConnection) ([]string, error) {
	searchRequest := ldap.NewSearchRequest(
		conn.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(&(objectCategory=person)(objectClass=user))",
		[]string{"sAMAccountName"},
		nil,
	)
	
	sr, err := conn.LDAPConn.SearchWithPaging(searchRequest, 1000) // 限制返回数量
	if err != nil {
		return nil, err
	}
	
	var users []string
	for _, entry := range sr.Entries {
		if username := entry.GetAttributeValue("sAMAccountName"); username != "" {
			users = append(users, username)
		}
	}
	
	if len(users) > 0 {
		common.LogSuccess(fmt.Sprintf("发现 %d 个域用户", len(users)))
	}
	
	return users, nil
}

// getDomainAdmins 获取域管理员
func (p *DCInfoPlugin) getDomainAdmins(conn *DomainConnection) ([]string, error) {
	searchRequest := ldap.NewSearchRequest(
		conn.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(&(objectCategory=group)(cn=Domain Admins))",
		[]string{"member"},
		nil,
	)
	
	sr, err := conn.LDAPConn.SearchWithPaging(searchRequest, 10000)
	if err != nil {
		return nil, err
	}
	
	var admins []string
	if len(sr.Entries) > 0 {
		members := sr.Entries[0].GetAttributeValues("member")
		for _, memberDN := range members {
			// 简化：仅提取CN部分
			if parts := strings.Split(memberDN, ","); len(parts) > 0 {
				if cnPart := parts[0]; strings.HasPrefix(cnPart, "CN=") {
					adminName := strings.TrimPrefix(cnPart, "CN=")
					admins = append(admins, adminName)
				}
			}
		}
	}
	
	if len(admins) > 0 {
		common.LogSuccess(fmt.Sprintf("发现 %d 个域管理员", len(admins)))
	}
	
	return admins, nil
}

// getComputers 获取域计算机
func (p *DCInfoPlugin) getComputers(conn *DomainConnection) ([]map[string]string, error) {
	searchRequest := ldap.NewSearchRequest(
		conn.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(&(objectClass=computer))",
		[]string{"cn", "operatingSystem", "dNSHostName"},
		nil,
	)
	
	sr, err := conn.LDAPConn.SearchWithPaging(searchRequest, 1000) // 限制返回数量
	if err != nil {
		return nil, err
	}
	
	var computers []map[string]string
	for _, entry := range sr.Entries {
		computer := map[string]string{
			"name":    entry.GetAttributeValue("cn"),
			"os":      entry.GetAttributeValue("operatingSystem"),
			"dns":     entry.GetAttributeValue("dNSHostName"),
		}
		computers = append(computers, computer)
	}
	
	if len(computers) > 0 {
		common.LogSuccess(fmt.Sprintf("发现 %d 台域计算机", len(computers)))
	}
	
	return computers, nil
}

// GetLocalData 获取域本地数据
func (p *DCInfoPlugin) GetLocalData(ctx context.Context) (map[string]interface{}, error) {
	data := make(map[string]interface{})
	data["plugin_type"] = "dcinfo"
	data["requires_domain"] = true
	return data, nil
}

// ExtractData 提取域数据
func (p *DCInfoPlugin) ExtractData(ctx context.Context, info *common.HostInfo, data map[string]interface{}) (*base.ExploitResult, error) {
	return &base.ExploitResult{
		Success: true,
		Output:  "域控信息收集完成",
		Data:    data,
	}, nil
}

// 插件注册函数
func init() {
	base.GlobalPluginRegistry.Register("dcinfo", base.NewSimplePluginFactory(
		&base.PluginMetadata{
			Name:        "dcinfo",
			Version:     "1.0.0",
			Author:      "fscan-team",
			Description: "Windows域控制器信息收集插件",
			Category:    "local",
			Tags:        []string{"local", "domain", "ldap", "windows"},
			Protocols:   []string{"local"},
		},
		func() base.Plugin {
			return NewDCInfoPlugin()
		},
	))
}