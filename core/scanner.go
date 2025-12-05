package core

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
	"github.com/shadow1ng/fscan/webscan/lib"
)

// ScanStrategy 定义扫描策略接口（简化版）
type ScanStrategy interface {
	// 执行扫描的主要方法
	Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup)

	// 插件管理方法
	GetPlugins() ([]string, bool)
	IsPluginApplicableByName(pluginName string, targetHost string, targetPort int, isCustomMode bool) bool
}

// selectStrategy 根据扫描配置选择适当的扫描策略
func selectStrategy(config *common.Config, info common.HostInfo) ScanStrategy {
	switch {
	case config.Scan.AliveOnly || config.Scan.Mode == "icmp":
		common.LogBase(i18n.GetText("scan_mode_alive_selected"))
		return NewAliveScanStrategy()
	case config.Scan.LocalMode:
		common.LogBase(i18n.GetText("scan_mode_local_selected"))
		return NewLocalScanStrategy()
	case len(common.URLs) > 0:
		common.LogBase(i18n.GetText("scan_mode_web_selected"))
		return NewWebScanStrategy()
	default:
		common.LogBase(i18n.GetText("scan_mode_service_selected"))
		return NewServiceScanStrategy()
	}
}

// RunScan 执行整体扫描流程（简化版，移除不必要的包装）
func RunScan(info common.HostInfo) {
	// 获取全局配置和状态
	config := common.GetGlobalConfig()
	state := common.GetGlobalState()

	common.LogBase(i18n.GetText("scan_info_start"))
	if err := lib.Inithttp(); err != nil {
		common.LogError(fmt.Sprintf("HTTP客户端初始化失败: %v", err))
		os.Exit(1)
	}

	// 选择策略
	strategy := selectStrategy(config, info)

	// 并发控制初始化
	ch := make(chan struct{}, config.Scan.ThreadNum)
	wg := sync.WaitGroup{}

	// 执行策略
	strategy.Execute(config, state, info, ch, &wg)

	// 等待所有扫描完成
	wg.Wait()

	// 检查是否有活跃的连接需要维持
	if config.Advanced.ReverseShellActive || config.Advanced.Socks5ProxyActive || config.Advanced.ForwardShellActive {
		if config.Advanced.ReverseShellActive {
			common.LogBase("检测到活跃的反弹Shell，保持程序运行...")
		}
		if config.Advanced.Socks5ProxyActive {
			common.LogBase("检测到活跃的SOCKS5代理，保持程序运行...")
		}
		if config.Advanced.ForwardShellActive {
			common.LogBase("检测到活跃的正向Shell，保持程序运行...")
		}
		common.LogBase("按 Ctrl+C 退出程序")

		// 优雅等待信号
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
		<-sigChan
		common.LogBase("收到退出信号，正在关闭...")
	}

	// 完成扫描
	finishScan(state)
}

// finishScan 完成扫描并输出结果
func finishScan(state *common.State) {
	// 确保进度条正确完成
	if common.IsProgressActive() {
		common.FinishProgressBar()
	}

	// 输出扫描完成信息
	common.LogBase(fmt.Sprintf("扫描任务完成，耗时 %v，已扫描 %d 个目标", state.GetEnd(), state.GetNum()))
}

// parsePort 解析并验证端口号
// 返回值: 有效端口(1-65535), 非法输入返回0并记录警告
func parsePort(ports string, host string) int {
	if ports == "" {
		return 0
	}

	port, err := strconv.Atoi(ports)
	if err != nil {
		common.LogError(fmt.Sprintf("主机 %s 端口格式非法: %s", host, ports))
		return 0
	}

	// 验证端口范围: 1-65535
	if port < 1 || port > 65535 {
		common.LogError(fmt.Sprintf("主机 %s 端口超出范围: %d (有效范围: 1-65535)", host, port))
		return 0
	}

	return port
}

// ExecuteScanTasks 任务执行通用框架（流式处理，无预构建任务列表）
func ExecuteScanTasks(config *common.Config, state *common.State, targets []common.HostInfo, strategy ScanStrategy, ch chan struct{}, wg *sync.WaitGroup) {
	// 获取要执行的插件
	pluginsToRun, isCustomMode := strategy.GetPlugins()

	// 预计算任务数量用于进度条
	taskCount := countApplicableTasks(targets, pluginsToRun, isCustomMode, strategy)

	// 初始化进度条
	if taskCount > 0 && config.Output.ShowProgress {
		description := i18n.GetText("progress_scanning_description")
		common.InitProgressBar(int64(taskCount), description)
	}

	// 流式执行任务，避免预构建大量任务对象
	for _, target := range targets {
		targetPort := target.Port

		for _, pluginName := range pluginsToRun {
			// 使用Exists检查避免不必要的插件实例创建
			if !plugins.Exists(pluginName) {
				continue
			}

			// 检查插件是否适用于当前目标
			if strategy.IsPluginApplicableByName(pluginName, target.Host, targetPort, isCustomMode) {
				executeScanTask(state, pluginName, target, ch, wg)
			}
		}
	}
}

// countApplicableTasks 计算适用的任务数量（用于进度条初始化）
func countApplicableTasks(targets []common.HostInfo, pluginsToRun []string, isCustomMode bool, strategy ScanStrategy) int {
	count := 0
	for _, target := range targets {
		targetPort := target.Port

		for _, pluginName := range pluginsToRun {
			// 使用Exists检查避免不必要的插件实例创建
			if plugins.Exists(pluginName) &&
				strategy.IsPluginApplicableByName(pluginName, target.Host, targetPort, isCustomMode) {
				count++
			}
		}
	}
	return count
}

// executeScanTask 执行单个扫描任务（合并原 scheduleScanTask 和 executeSingleScan）
func executeScanTask(state *common.State, pluginName string, target common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	wg.Add(1)
	ch <- struct{}{} // 获取并发槽位

	go func() {
		// 开始监控插件任务
		monitor := common.GetConcurrencyMonitor()
		monitor.StartPluginTask()

		defer func() {
			// 捕获并记录任何可能的panic
			if r := recover(); r != nil {
				common.LogError(fmt.Sprintf("插件 %s 扫描 %s:%d 时panic: %v",
					pluginName, target.Host, target.Port, r))
			}

			// 更新统计和进度（任务真正完成时才更新）
			state.IncrementNum()
			common.UpdateProgressBar(1)

			// 完成任务，释放资源
			monitor.FinishPluginTask()
			wg.Done()
			<-ch // 释放并发槽位
		}()

		// 执行扫描（使用统一插件系统）
		plugin := plugins.Get(pluginName)
		if plugin != nil {
			result := plugin.Scan(context.Background(), &target)
			if result != nil && result.Error != nil {
				common.LogError(fmt.Sprintf("插件扫描错误 %s:%d - %v", target.Host, target.Port, result.Error))
			}
		}
	}()
}

// 已移除未使用的 Scan 方法
