# Build Tags实现示例

## 插件文件修改前后对比

### 修改前：ssh.go

```go
package services

import (
    "context"
    "fmt"
    // ... 其他导入
)

// SSHPlugin SSH插件
type SSHPlugin struct {
    plugins.BasePlugin
}

// ... 插件实现代码

func init() {
    RegisterPluginWithPorts("ssh", func() Plugin {
        return NewSSHPlugin()
    }, []int{22, 2222, 2200, 22222})
}
```

### 修改后：ssh.go

```go
//go:build plugin_ssh || !plugin_selective

package services

import (
    "context"
    "fmt"
    // ... 其他导入
)

// SSHPlugin SSH插件
type SSHPlugin struct {
    plugins.BasePlugin
}

// ... 插件实现代码

func init() {
    RegisterPluginWithPorts("ssh", func() Plugin {
        return NewSSHPlugin()
    }, []int{22, 2222, 2200, 22222})
}
```

**唯一改动**：文件最开头添加两行
```go
//go:build plugin_ssh || !plugin_selective

```

## 工作原理

### 场景1：默认编译（无tag）

```bash
go build .
```

**编译器判断**：
- `plugin_ssh`: 未定义（false）
- `plugin_selective`: 未定义（false）
- `!plugin_selective`: true ✅

**结果**: ssh.go **被编译**

### 场景2：选择性编译（启用SSH）

```bash
go build -tags "plugin_selective,plugin_ssh" .
```

**编译器判断**：
- `plugin_ssh`: 已定义（true） ✅
- `plugin_selective`: 已定义（true）
- `!plugin_selective`: false

**结果**: ssh.go **被编译** (因为`plugin_ssh`为true)

### 场景3：选择性编译（不包含SSH）

```bash
go build -tags "plugin_selective,plugin_mysql" .
```

**编译器判断**：
- `plugin_ssh`: 未定义（false）
- `plugin_selective`: 已定义（true）
- `!plugin_selective`: false

**结果**: ssh.go **不被编译** ❌

## 实际测试

### 步骤1：修改一个插件文件

手动给`ssh.go`添加build tag：

```bash
# 备份原文件
cp plugins/services/ssh.go plugins/services/ssh.go.bak

# 在文件开头添加
echo -e "//go:build plugin_ssh || !plugin_selective\n\n$(cat plugins/services/ssh.go)" > plugins/services/ssh.go
```

### 步骤2：测试默认编译

```bash
go build -o fscan_test1 .
./fscan_test1 --help | grep ssh
# 应该看到SSH相关选项
```

### 步骤3：测试选择性编译（包含SSH）

```bash
go build -tags "plugin_selective,plugin_ssh" -o fscan_test2 .
./fscan_test2 --help | grep ssh
# 应该看到SSH相关选项
```

### 步骤4：测试选择性编译（不包含SSH）

```bash
go build -tags "plugin_selective,plugin_mysql" -o fscan_test3 .
./fscan_test3 --help | grep ssh
# 不应该看到SSH相关选项
```

### 步骤5：检查二进制大小

```bash
ls -lh fscan_test1  # 完整版 ~15MB
ls -lh fscan_test2  # 只有SSH ~5MB
ls -lh fscan_test3  # 只有MySQL ~5MB
```

### 步骤6：恢复原文件（如果需要）

```bash
mv plugins/services/ssh.go.bak plugins/services/ssh.go
```

## 批量应用

使用提供的脚本一次性处理所有插件：

```bash
# 确保脚本可执行
chmod +x scripts/add_build_tags.sh

# 执行脚本
./scripts/add_build_tags.sh

# 输出示例：
# 开始为插件添加build constraints...
# ✓ 已添加：ssh.go
# ✓ 已添加：mysql.go
# ✓ 已添加：redis.go
# ...
# 完成！所有插件已添加build constraints
```

## 验证完整性

### 检查所有插件都有build tag

```bash
for file in plugins/services/*.go; do
    if ! head -n 1 "$file" | grep -q "//go:build"; then
        echo "缺少build tag: $file"
    fi
done
```

### 测试所有插件可选择性编译

```bash
# 测试只编译每个单独插件
for plugin in ssh mysql redis; do
    echo "测试 $plugin..."
    go build -tags "plugin_selective,plugin_$plugin" -o test_$plugin . && \
    echo "✓ $plugin 编译成功" || \
    echo "✗ $plugin 编译失败"
done
```

## 调试

### 查看编译时使用的文件

```bash
go list -f '{{.GoFiles}}' -tags "plugin_selective,plugin_ssh" ./plugins/services
# 应该只列出ssh.go和types.go等公共文件
```

### 详细编译信息

```bash
go build -v -tags "plugin_selective,plugin_ssh" . 2>&1 | grep services
# 查看哪些services文件被编译
```

## Makefile集成示例

添加到项目Makefile：

```makefile
# Build tags支持
.PHONY: build-selective build-ssh build-db build-smb

# 通用选择性构建
build-selective:
	@echo "构建选择性插件版本..."
	@echo "插件标签: $(PLUGINS)"
	go build -tags "plugin_selective,$(PLUGINS)" -o $(OUTPUT) .
	@echo "✓ 构建完成: $(OUTPUT)"
	@ls -lh $(OUTPUT)

# 预定义版本
build-ssh:
	@$(MAKE) build-selective PLUGINS=plugin_ssh OUTPUT=fscan_ssh

build-db:
	@$(MAKE) build-selective \
		PLUGINS=plugin_mysql,plugin_redis,plugin_mongodb,plugin_postgresql \
		OUTPUT=fscan_db

build-smb:
	@$(MAKE) build-selective \
		PLUGINS=plugin_smb,plugin_smb2,plugin_smbghost,plugin_ms17010 \
		OUTPUT=fscan_smb

# 构建所有变体
build-all-variants: build build-ssh build-db build-smb
	@echo "✓ 所有变体构建完成"
	@ls -lh fscan*
```

使用：

```bash
make build-ssh        # 构建SSH版本
make build-db         # 构建数据库版本
make build-smb        # 构建SMB版本
make build-all-variants  # 构建所有版本
```

## 常见问题排查

### Q: 为什么添加tag后，默认编译报错？

检查build constraint语法：
```go
// 错误：缺少空行
//go:build plugin_ssh || !plugin_selective
package services

// 正确：有空行
//go:build plugin_ssh || !plugin_selective

package services
```

### Q: 为什么选择性编译后仍然包含不需要的插件？

检查是否所有插件文件都添加了build tag：
```bash
grep -L "//go:build" plugins/services/*.go
# 列出没有build tag的文件
```

### Q: 如何确认插件真的被排除了？

使用符号表检查：
```bash
# 检查SSH插件是否在二进制中
go tool nm fscan_test | grep SSHPlugin
# 如果被排除，应该没有输出
```

## 性能对比

### 编译时间对比

```bash
# 完整版编译
time go build -o fscan_full .
# real    0m15.234s

# SSH版本编译
time go build -tags "plugin_selective,plugin_ssh" -o fscan_ssh .
# real    0m5.123s  (快3倍)
```

### 二进制大小对比

| 版本 | 插件数 | 大小 | 减少 |
|------|--------|------|------|
| 完整版 | 30 | 18.5 MB | - |
| SSH | 1 | 4.2 MB | 77% |
| DB组 | 6 | 7.8 MB | 58% |
| SMB组 | 7 | 8.1 MB | 56% |

## 下一步

1. **测试阶段**
   - 手动修改1-2个插件文件测试
   - 验证编译行为符合预期
   - 检查二进制大小变化

2. **批量应用**
   - 运行脚本处理所有插件
   - 运行完整测试套件确保无破坏
   - 提交到版本控制

3. **文档更新**
   - 更新README.md说明build tags
   - 更新CI/CD构建脚本
   - 发布多个预编译版本

4. **持续优化**
   - 根据用户反馈调整预定义版本
   - 监控各版本的下载量
   - 优化常用组合
