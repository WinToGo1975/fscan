# ============================================================================
# Build Tags支持 - 添加到Makefile
# ============================================================================

# 颜色定义（如果Makefile中没有）
BLUE   := \033[34m
GREEN  := \033[32m
YELLOW := \033[33m
NC     := \033[0m

# 通用选择性构建函数
.PHONY: build-selective
build-selective:
	@echo "$(BLUE)构建选择性插件版本...$(NC)"
	@echo "插件: $(PLUGINS)"
	@echo "输出: $(OUTPUT)"
	$(GO) build -tags "plugin_selective,$(PLUGINS)" -ldflags "$(LDFLAGS)" -o $(OUTPUT) .
	@echo "$(GREEN)✓ 构建完成$(NC)"
	@ls -lh $(OUTPUT)

# ============================================================================
# 预定义版本
# ============================================================================

## build-ssh: 构建SSH专用版本（轻量级）
.PHONY: build-ssh
build-ssh:
	@$(MAKE) build-selective \
		PLUGINS=plugin_ssh \
		OUTPUT=$(BINARY_NAME)_ssh$(BINARY_SUFFIX)
	@echo "$(GREEN)SSH版本已构建：仅包含SSH插件$(NC)"

## build-db: 构建数据库专用版本
.PHONY: build-db
build-db:
	@$(MAKE) build-selective \
		PLUGINS=plugin_mysql,plugin_redis,plugin_mongodb,plugin_postgresql,plugin_mssql,plugin_oracle \
		OUTPUT=$(BINARY_NAME)_db$(BINARY_SUFFIX)
	@echo "$(GREEN)数据库版本已构建：包含6个数据库插件$(NC)"

## build-smb: 构建SMB专用版本
.PHONY: build-smb
build-smb:
	@$(MAKE) build-selective \
		PLUGINS=plugin_smb,plugin_smb2,plugin_smbghost,plugin_smbinfo,plugin_ms17010,plugin_findnet,plugin_netbios \
		OUTPUT=$(BINARY_NAME)_smb$(BINARY_SUFFIX)
	@echo "$(GREEN)SMB版本已构建：包含7个SMB/Windows插件$(NC)"

## build-light: 构建轻量级版本（常用插件）
.PHONY: build-light
build-light:
	@$(MAKE) build-selective \
		PLUGINS=plugin_ssh,plugin_mysql,plugin_redis,plugin_ftp,plugin_smb \
		OUTPUT=$(BINARY_NAME)_light$(BINARY_SUFFIX)
	@echo "$(GREEN)轻量版本已构建：包含5个常用插件$(NC)"

## build-net: 构建网络服务版本
.PHONY: build-net
build-net:
	@$(MAKE) build-selective \
		PLUGINS=plugin_ssh,plugin_ftp,plugin_telnet,plugin_rdp,plugin_vnc,plugin_smtp,plugin_snmp \
		OUTPUT=$(BINARY_NAME)_net$(BINARY_SUFFIX)
	@echo "$(GREEN)网络版本已构建：包含7个网络服务插件$(NC)"

# ============================================================================
# 批量构建
# ============================================================================

## build-all-variants: 构建所有变体版本
.PHONY: build-all-variants
build-all-variants: build build-ssh build-db build-smb build-light build-net
	@echo ""
	@echo "$(GREEN)=== 所有版本构建完成 ===$(NC)"
	@echo ""
	@ls -lh $(BINARY_NAME)*$(BINARY_SUFFIX) | awk '{printf "  %-30s %10s\n", $$9, $$5}'
	@echo ""

## build-variants-release: 构建所有平台的所有变体（用于发布）
.PHONY: build-variants-release
build-variants-release:
	@echo "$(BLUE)构建所有平台的所有变体版本...$(NC)"
	@for os in linux windows darwin; do \
		for arch in amd64 arm64; do \
			echo ""; \
			echo "$(YELLOW)构建 $$os/$$arch 完整版...$(NC)"; \
			GOOS=$$os GOARCH=$$arch $(MAKE) build OUTPUT=dist/$(BINARY_NAME)_$${os}_$${arch}$(if $(filter windows,$$os),.exe,); \
			echo "$(YELLOW)构建 $$os/$$arch SSH版...$(NC)"; \
			GOOS=$$os GOARCH=$$arch $(MAKE) build-ssh OUTPUT=dist/$(BINARY_NAME)_ssh_$${os}_$${arch}$(if $(filter windows,$$os),.exe,); \
			echo "$(YELLOW)构建 $$os/$$arch DB版...$(NC)"; \
			GOOS=$$os GOARCH=$$arch $(MAKE) build-db OUTPUT=dist/$(BINARY_NAME)_db_$${os}_$${arch}$(if $(filter windows,$$os),.exe,); \
		done \
	done
	@echo ""
	@echo "$(GREEN)✓ 所有平台变体构建完成$(NC)"
	@ls -lh dist/

# ============================================================================
# 辅助工具
# ============================================================================

## add-build-tags: 为所有插件添加build tags
.PHONY: add-build-tags
add-build-tags:
	@echo "$(BLUE)为所有插件添加build tags...$(NC)"
	@if [ -f scripts/add_build_tags.sh ]; then \
		chmod +x scripts/add_build_tags.sh && \
		./scripts/add_build_tags.sh; \
	else \
		echo "$(YELLOW)警告: scripts/add_build_tags.sh 不存在$(NC)"; \
		exit 1; \
	fi

## verify-build-tags: 验证所有插件都有build tags
.PHONY: verify-build-tags
verify-build-tags:
	@echo "$(BLUE)验证build tags...$(NC)"
	@missing=0; \
	for file in plugins/services/*.go; do \
		if [ "$$file" = "plugins/services/types.go" ]; then continue; fi; \
		if ! head -n 1 "$$file" | grep -q "//go:build"; then \
			echo "$(YELLOW)缺少build tag: $$file$(NC)"; \
			missing=$$((missing + 1)); \
		fi \
	done; \
	if [ $$missing -eq 0 ]; then \
		echo "$(GREEN)✓ 所有插件都有build tags$(NC)"; \
	else \
		echo "$(YELLOW)⚠ 发现 $$missing 个文件缺少build tags$(NC)"; \
		exit 1; \
	fi

## list-plugins: 列出所有可用插件
.PHONY: list-plugins
list-plugins:
	@echo "$(BLUE)可用插件列表:$(NC)"
	@echo ""
	@echo "数据库类:"
	@echo "  - plugin_mysql"
	@echo "  - plugin_redis"
	@echo "  - plugin_mongodb"
	@echo "  - plugin_postgresql"
	@echo "  - plugin_oracle"
	@echo "  - plugin_mssql"
	@echo "  - plugin_elasticsearch"
	@echo "  - plugin_cassandra"
	@echo "  - plugin_neo4j"
	@echo "  - plugin_memcached"
	@echo ""
	@echo "远程访问类:"
	@echo "  - plugin_ssh"
	@echo "  - plugin_ftp"
	@echo "  - plugin_telnet"
	@echo "  - plugin_rdp"
	@echo "  - plugin_vnc"
	@echo ""
	@echo "SMB/Windows类:"
	@echo "  - plugin_smb"
	@echo "  - plugin_smb2"
	@echo "  - plugin_smbghost"
	@echo "  - plugin_smbinfo"
	@echo "  - plugin_ms17010"
	@echo "  - plugin_findnet"
	@echo "  - plugin_netbios"
	@echo ""
	@echo "消息队列类:"
	@echo "  - plugin_kafka"
	@echo "  - plugin_rabbitmq"
	@echo "  - plugin_activemq"
	@echo ""
	@echo "其他服务:"
	@echo "  - plugin_ldap"
	@echo "  - plugin_snmp"
	@echo "  - plugin_smtp"
	@echo "  - plugin_rsync"
	@echo ""
	@echo "使用示例:"
	@echo "  make build-selective PLUGINS=plugin_ssh,plugin_mysql OUTPUT=fscan_custom"

## compare-sizes: 对比不同版本的大小
.PHONY: compare-sizes
compare-sizes: build build-ssh build-db build-smb build-light
	@echo ""
	@echo "$(BLUE)=== 二进制大小对比 ===$(NC)"
	@echo ""
	@printf "%-20s %10s %8s\n" "版本" "大小" "减少"
	@printf "%-20s %10s %8s\n" "----" "----" "----"
	@full_size=$$(stat -f%z $(BINARY_NAME)$(BINARY_SUFFIX) 2>/dev/null || stat -c%s $(BINARY_NAME)$(BINARY_SUFFIX) 2>/dev/null); \
	printf "%-20s %10d %8s\n" "完整版 (30插件)" $$full_size "-"; \
	for variant in ssh db smb light; do \
		file=$(BINARY_NAME)_$${variant}$(BINARY_SUFFIX); \
		if [ -f "$$file" ]; then \
			size=$$(stat -f%z $$file 2>/dev/null || stat -c%s $$file 2>/dev/null); \
			reduction=$$(echo "scale=1; (1 - $$size/$$full_size) * 100" | bc); \
			printf "%-20s %10d %7.1f%%\n" "$${variant}版" $$size $$reduction; \
		fi \
	done
	@echo ""

# ============================================================================
# 使用示例
# ============================================================================
#
# 默认构建（所有插件）:
#   make build
#
# 构建SSH版本:
#   make build-ssh
#
# 构建数据库版本:
#   make build-db
#
# 构建所有变体:
#   make build-all-variants
#
# 自定义插件组合:
#   make build-selective PLUGINS=plugin_ssh,plugin_mysql,plugin_redis OUTPUT=fscan_custom
#
# 添加build tags:
#   make add-build-tags
#
# 验证build tags:
#   make verify-build-tags
#
# 对比大小:
#   make compare-sizes
#
# ============================================================================
