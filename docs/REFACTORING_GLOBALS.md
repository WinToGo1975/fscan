# 全局变量重构 - 迁移指南

## 问题诊断

### 现状
- **40+ 个全局变量** 散落在 `common/globals.go`
- **85 处直接赋值** 在整个代码库中
- **无法测试** - 所有测试共享全局状态
- **无法并发** - 全局变量会互相干扰
- **调试困难** - 不知道谁在什么时候修改了配置

### Linus 品味视角
"Bad programmers worry about the code. Good programmers worry about data structures."

现在的数据结构错了：
```
命令行参数 → 40+个全局变量 → 被任何地方读写 → 混乱
```

正确的数据结构应该是：
```
命令行参数 → Config对象 → 只读配置 → 作为参数传递
            → State对象  → 可变状态 → 有锁保护
```

## 解决方案

### 第一阶段：创建新架构（已完成 ✓）

#### 1. 定义数据结构
- `common/config_struct.go` - Config 不可变配置
- `common/state.go` - State 可变运行状态

#### 2. 数据所有权清晰
- **Config**: 初始化后只读，可安全共享
- **State**: 明确的 owner，通过方法修改，有锁保护

#### 3. 保持向后兼容
- 全局变量保留（过渡期）
- `Config.SyncToGlobals()` - 配置同步回全局变量
- `State.SyncToGlobals()` - 状态同步回全局变量

### 第二阶段：渐进式迁移（进行中）

#### 已完成
1. ✓ 创建 `Config` 和 `State` 结构体
2. ✓ 添加 `NewConfig()` 和 `NewState()` 构造函数
3. ✓ 在 `main.go` 中初始化全局实例
4. ✓ 编译验证通过

#### 下一步
1. 修改核心函数签名，接受 `*Config` 和 `*State` 参数
2. 逐步迁移调用点从全局变量改为参数
3. 删除 `SyncToGlobals()` 调用
4. 最终删除全局变量

## 使用指南

### 当前（过渡期）

```go
// main.go
func main() {
    // 解析命令行 → 全局变量
    common.Flag(&info)
    common.Parse(&info)

    // 创建配置对象
    common.InitGlobalConfigAndState()

    // 同步回全局变量（兼容现有代码）
    common.GetGlobalConfig().SyncToGlobals()
    common.GetGlobalState().SyncToGlobals()

    // 现有代码继续使用全局变量
    core.RunScan(info)
}
```

### 未来目标

```go
// main.go
func main() {
    // 解析命令行 → Config 对象
    config := parseFlags()
    state := common.NewState()

    // 直接传递配置对象
    core.RunScan(config, state, info)
}

// core/scanner.go
func RunScan(config *common.Config, state *common.State, info common.HostInfo) {
    // 不再访问 common.ThreadNum
    pool := NewThreadPool(config.Scan.ThreadNum)

    // 不再访问 common.PacketCount
    state.IncrementPacketCount()
}
```

## 迁移清单

### 高优先级（核心模块）
- [ ] `core/scanner.go` - 主扫描器
- [ ] `core/service_scanner.go` - 服务扫描
- [ ] `core/alive_scanner.go` - 存活检测
- [ ] `webscan/web_scan.go` - Web扫描

### 中优先级（插件系统）
- [ ] `plugins/services/*.go` - 服务插件
- [ ] `plugins/web/*.go` - Web插件
- [ ] `plugins/local/*.go` - 本地插件

### 低优先级（辅助功能）
- [ ] `common/api.go` - API接口
- [ ] `common/network.go` - 网络工具

## 技术细节

### Config 结构
```go
type Config struct {
    Scan        *ScanConfig        // 扫描配置
    Credentials *CredentialConfig  // 认证配置
    Network     *NetworkConfig     // 网络配置
    Output      *OutputConfig      // 输出配置
    Advanced    *AdvancedConfig    // 高级功能
}
```

### State 结构
```go
type State struct {
    // 原子计数器
    packetCount            int64
    tcpSuccessPacketCount  int64
    // ...

    // 互斥锁保护
    outputMutex sync.Mutex

    // 方法
    IncrementPacketCount() int64
    GetPacketCount() int64
}
```

### 线程安全
- **Config**: 不可变，无需锁
- **State**: 所有修改通过方法，内部使用 `atomic` 或 `mutex`

## 编码规范

### 好的模式 ✓
```go
// 显式依赖
func ScanHost(config *Config, state *State, info *HostInfo) error {
    timeout := config.Scan.Timeout
    state.IncrementPacketCount()
}
```

### 坏的模式 ✗
```go
// 隐式依赖全局变量
func ScanHost(info *HostInfo) error {
    timeout := common.Timeout  // 糟糕！
    common.IncrementPacketCount()  // 糟糕！
}
```

## 测试策略

### 过渡期
```go
func TestScan(t *testing.T) {
    // 初始化全局实例
    common.InitGlobalConfigAndState()

    // 现有测试继续工作
    RunScan(info)
}
```

### 未来
```go
func TestScan(t *testing.T) {
    // 每个测试独立的配置
    config := &Config{
        Scan: &ScanConfig{ThreadNum: 10},
    }
    state := NewState()

    // 完全隔离的测试
    RunScan(config, state, info)
}
```

## 关键指标

| 指标 | 当前 | 目标 |
|------|------|------|
| 全局变量数量 | 40+ | 0 |
| 直接赋值 | 85 | 0 |
| 函数签名修改 | 0 | ~50 |
| 测试隔离 | ✗ | ✓ |
| 并发安全 | ✗ | ✓ |

## 参考资料

### Linus 的智慧
- "Good taste" - 消除特殊情况
- "Bad programmers worry about code, good programmers worry about data structures"
- 简洁是一切的保证

### 相关文件
- `common/config_struct.go` - 配置结构定义
- `common/state.go` - 状态管理
- `common/globals.go` - 旧的全局变量（将逐步移除）

## 常见问题

### Q: 为什么不一次性删除所有全局变量？
A: "Never break userspace" - 渐进式迁移确保每一步都可编译、可测试。

### Q: 过渡期会持续多久？
A: 按模块迁移，预计 2-4 周完成核心模块。

### Q: 如何处理测试？
A: 过渡期测试继续使用全局变量，迁移完成后重写为隔离测试。

---

**记住：这不是为不存在的问题设计解决方案，这是解决真实的架构问题。**

数据结构对了，代码自然就对了。
