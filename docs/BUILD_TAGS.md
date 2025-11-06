# 插件选择性编译指南

## 概述

fscan支持通过Go build tags选择性编译插件，允许你构建只包含所需插件的轻量级版本。

## 设计原则

### Linus式简洁设计

> "好品味"意味着消除特殊情况，而不是增加抽象层。

1. **默认行为不变** - 无需任何配置，`go build`编译所有插件
2. **显式选择** - 用户明确指定需要哪些插件，不猜测需求
3. **零运行时成本** - 编译时决策，不是运行时检查

### Build Constraint逻辑

每个插件文件包含：
```go
//go:build plugin_<name> || !plugin_selective
```

**逻辑**：
- `plugin_<name>`: 显式启用该插件
- `!plugin_selective`: 非选择性模式（默认）

当**不指定任何tag**时，`!plugin_selective`为true，所有插件编译。
当**指定`plugin_selective`**时，只编译显式指定的插件。

## 使用方法

### 默认模式（编译所有插件）

```bash
# 标准编译 - 包含所有30个插件
go build .

# 或者使用Makefile
make build
```

**二进制大小**: ~15-20MB（包含所有插件）

### 选择性模式（只编译指定插件）

```bash
# 只编译SSH插件
go build -tags "plugin_selective,plugin_ssh" -o fscan_ssh .

# 编译SSH + MySQL + Redis
go build -tags "plugin_selective,plugin_ssh,plugin_mysql,plugin_redis" -o fscan_light .
```

**二进制大小**: ~5-8MB（取决于选择的插件数量）

## 常见场景

### 场景1: 轻量级SSH扫描器

只需要SSH弱密码检测：

```bash
go build -tags "plugin_selective,plugin_ssh" -o fscan_ssh .
```

**包含**: SSH插件
**大小**: ~5MB
**用途**: 快速SSH弱密码扫描

### 场景2: 数据库安全审计

只需要数据库相关插件：

```bash
go build -tags "plugin_selective,plugin_mysql,plugin_redis,plugin_mongodb,plugin_postgresql,plugin_oracle,plugin_mssql" -o fscan_db .
```

**包含**: MySQL, Redis, MongoDB, PostgreSQL, Oracle, MSSQL
**大小**: ~8MB
**用途**: 数据库弱密码审计

### 场景3: SMB安全评估

只需要SMB相关插件：

```bash
go build -tags "plugin_selective,plugin_smb,plugin_smb2,plugin_smbghost,plugin_smbinfo,plugin_ms17010,plugin_findnet,plugin_netbios" -o fscan_smb .
```

**包含**: SMB全系列插件
**大小**: ~7MB
**用途**: Windows网络安全评估

### 场景4: 网络服务扫描

常见网络服务：

```bash
go build -tags "plugin_selective,plugin_ssh,plugin_ftp,plugin_telnet,plugin_rdp,plugin_vnc,plugin_smtp" -o fscan_net .
```

**包含**: SSH, FTP, Telnet, RDP, VNC, SMTP
**大小**: ~6MB
**用途**: 通用网络服务扫描

## 可用插件列表

### 数据库类 (Database)
- `plugin_mysql` - MySQL/MariaDB
- `plugin_redis` - Redis
- `plugin_mongodb` - MongoDB
- `plugin_postgresql` - PostgreSQL
- `plugin_oracle` - Oracle Database
- `plugin_mssql` - Microsoft SQL Server
- `plugin_elasticsearch` - Elasticsearch
- `plugin_cassandra` - Apache Cassandra
- `plugin_neo4j` - Neo4j Graph Database
- `plugin_memcached` - Memcached

### 远程访问类 (Remote Access)
- `plugin_ssh` - SSH
- `plugin_ftp` - FTP
- `plugin_telnet` - Telnet
- `plugin_rdp` - RDP (Remote Desktop)
- `plugin_vnc` - VNC

### SMB/Windows类 (SMB/Windows)
- `plugin_smb` - SMB
- `plugin_smb2` - SMBv2
- `plugin_smbghost` - SMB Ghost (CVE-2020-0796)
- `plugin_smbinfo` - SMB信息收集
- `plugin_ms17010` - MS17-010 (永恒之蓝)
- `plugin_findnet` - Windows网络发现
- `plugin_netbios` - NetBIOS

### 消息队列类 (Message Queue)
- `plugin_kafka` - Apache Kafka
- `plugin_rabbitmq` - RabbitMQ
- `plugin_activemq` - Apache ActiveMQ

### 其他服务类 (Other Services)
- `plugin_ldap` - LDAP
- `plugin_snmp` - SNMP
- `plugin_smtp` - SMTP
- `plugin_rsync` - Rsync

## Makefile集成

添加到Makefile：

```makefile
# 构建选择性插件版本
build-selective:
	@echo "$(BLUE)构建选择性插件版本...$(NC)"
	@echo "插件: $(PLUGINS)"
	$(GO) build -tags "plugin_selective,$(PLUGINS)" -o $(BINARY_NAME) .
	@echo "$(GREEN)✓ 构建完成: $(BINARY_NAME)$(NC)"

# 预定义版本
build-ssh:
	@$(MAKE) build-selective PLUGINS=plugin_ssh BINARY_NAME=fscan_ssh

build-db:
	@$(MAKE) build-selective PLUGINS=plugin_mysql,plugin_redis,plugin_mongodb,plugin_postgresql BINARY_NAME=fscan_db

build-smb:
	@$(MAKE) build-selective PLUGINS=plugin_smb,plugin_smb2,plugin_smbghost,plugin_ms17010 BINARY_NAME=fscan_smb
```

使用：
```bash
make build-ssh    # 只编译SSH插件
make build-db     # 编译数据库插件
make build-smb    # 编译SMB相关插件
```

## 实现细节

### 自动添加Build Tags

运行脚本为所有插件添加build constraints：

```bash
chmod +x scripts/add_build_tags.sh
./scripts/add_build_tags.sh
```

脚本会：
1. 检测所有插件文件
2. 在文件头部添加`//go:build`指令
3. 保持包声明和import不变

### 手动添加Build Tag

如果需要手动添加，在文件最开头加入：

```go
//go:build plugin_ssh || !plugin_selective

package services
```

**注意**：
- `//go:build`后必须有空行
- 必须在package声明之前
- Go 1.17+语法（旧版本用`// +build`）

## 验证

### 检查编译的插件

```bash
# 构建后检查符号表
go tool nm fscan_ssh | grep "NewSSHPlugin"   # 应该找到
go tool nm fscan_ssh | grep "NewMySQLPlugin" # 不应该找到
```

### 二进制大小对比

```bash
# 完整版
go build -o fscan_full .
ls -lh fscan_full

# SSH版
go build -tags "plugin_selective,plugin_ssh" -o fscan_ssh .
ls -lh fscan_ssh

# 大小差异应该显著（通常减少50-70%）
```

## 注意事项

### 1. 编译时决策

Build tags是**编译时**决策，不是运行时。选择性编译后，未包含的插件代码完全不存在于二进制中。

### 2. 向后兼容

不指定任何tag时，行为与之前完全一致，所有插件都会编译进去。

### 3. 依赖管理

某些插件可能依赖大型第三方库（如Oracle驱动）。移除这些插件可以：
- 减少编译时间
- 减少二进制大小
- 避免CGO依赖

### 4. 组合使用

可以组合多个插件：

```bash
# 灵活组合
go build -tags "plugin_selective,plugin_ssh,plugin_mysql,plugin_redis,plugin_ftp" .
```

### 5. Go版本要求

- `//go:build` 语法需要 **Go 1.17+**
- 旧版本Go请使用 `// +build` 语法

## 最佳实践

### 1. 场景驱动选择

根据实际扫描场景选择插件：
- **内网渗透**: SSH + SMB + MySQL + Redis
- **云安全**: Redis + MongoDB + Elasticsearch
- **应急响应**: SMB全系列 + MS17-010

### 2. 持续集成

在CI/CD中构建多个版本：

```yaml
# .github/workflows/build.yml
jobs:
  build:
    strategy:
      matrix:
        variant:
          - name: full
            tags: ""
          - name: ssh
            tags: "plugin_selective,plugin_ssh"
          - name: db
            tags: "plugin_selective,plugin_mysql,plugin_redis,plugin_mongodb"
```

### 3. 文档化定制版本

如果发布多个预编译版本，清晰标注每个版本包含的插件：

```
fscan_v1.0.0_linux_amd64_full.tar.gz      (所有插件)
fscan_v1.0.0_linux_amd64_ssh.tar.gz       (仅SSH)
fscan_v1.0.0_linux_amd64_db.tar.gz        (数据库)
```

## 常见问题

### Q: 如何查看当前二进制包含哪些插件？

```bash
# 方法1: 运行时检查（需要添加--list-plugins参数）
./fscan --list-plugins

# 方法2: 符号表检查
go tool nm fscan | grep "init.*Plugin"
```

### Q: 能否运行时动态加载插件？

不能。Go的plugin系统在Windows不支持，且有诸多限制。Build tags的编译时选择是最实用的方案。

### Q: 如何快速试验？

```bash
# 先构建最小版本看效果
go build -tags "plugin_selective,plugin_ssh" -o test_ssh .

# 确认可用后再调整插件组合
go build -tags "plugin_selective,plugin_ssh,plugin_mysql" -o test_light .
```

## 总结

**核心优势**：
- ✅ 零运行时成本
- ✅ 完全向后兼容
- ✅ 减少50-70%二进制大小
- ✅ 简单直接，无过度设计

**Linus式哲学**：
> "这不是在猜测用户需要什么。这是给用户工具，让他们自己决定需要什么。"

编译时选择 > 运行时插拔 > 预定义分组 > 猜测需求
