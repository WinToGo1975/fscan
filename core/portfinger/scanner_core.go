package portfinger

import (
	_ "embed"
	"fmt"

	"github.com/shadow1ng/fscan/common"
)

// ProbeString 嵌入的nmap服务探测数据
//
//go:embed nmap-service-probes.txt
var ProbeString string

var v VScan
var null *Probe
var commonProbe *Probe

// Init 初始化VScan对象
func (vs *VScan) Init() {
	common.LogDebug("开始初始化VScan")
	vs.parseProbesFromContent(ProbeString)
	vs.parseProbesToMapKName()
	vs.SetusedProbes()
	common.LogDebug("VScan初始化完成")
}

// InitializeGlobalVScan 初始化全局VScan实例
func InitializeGlobalVScan() {
	common.LogDebug("开始初始化全局变量")

	v = VScan{}
	v.Init()

	// 获取并检查 NULL 探测器
	if nullProbe, ok := v.ProbesMapKName["NULL"]; ok {
		common.LogDebug(fmt.Sprintf("成功获取NULL探测器，Data长度: %d", len(nullProbe.Data)))
		null = &nullProbe
	} else {
		common.LogDebug("警告: 未找到NULL探测器")
	}

	// 获取并检查 GenericLines 探测器
	if genericProbe, ok := v.ProbesMapKName["GenericLines"]; ok {
		common.LogDebug(fmt.Sprintf("成功获取GenericLines探测器，Data长度: %d", len(genericProbe.Data)))
		commonProbe = &genericProbe
	} else {
		common.LogDebug("警告: 未找到GenericLines探测器")
	}

	common.LogDebug("全局变量初始化完成")
}

// GetGlobalVScan 获取全局VScan实例
func GetGlobalVScan() *VScan {
	return &v
}

// GetNullProbe 获取NULL探测器
func GetNullProbe() *Probe {
	return null
}

// GetCommonProbe 获取通用探测器
func GetCommonProbe() *Probe {
	return commonProbe
}

func init() {
	InitializeGlobalVScan()
}
