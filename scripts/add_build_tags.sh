#!/bin/bash
# 为所有插件添加build constraints
# 使用方法: ./scripts/add_build_tags.sh

set -e

SERVICES_DIR="plugins/services"

# 插件列表（从init()函数提取）
PLUGINS=(
    "ssh"
    "mysql"
    "redis"
    "mongodb"
    "postgresql"
    "oracle"
    "mssql"
    "ftp"
    "telnet"
    "smb"
    "smb2"
    "smbghost"
    "smbinfo"
    "ms17010"
    "findnet"
    "netbios"
    "rdp"
    "vnc"
    "snmp"
    "ldap"
    "elasticsearch"
    "kafka"
    "rabbitmq"
    "activemq"
    "memcached"
    "cassandra"
    "neo4j"
    "smtp"
    "rsync"
)

echo "开始为插件添加build constraints..."
echo "策略: //go:build plugin_<name> || !plugin_selective"
echo ""

for plugin in "${PLUGINS[@]}"; do
    file="${SERVICES_DIR}/${plugin}.go"

    if [ ! -f "$file" ]; then
        echo "⚠ 跳过：文件不存在 $file"
        continue
    fi

    # 检查是否已有build constraint
    if head -n 1 "$file" | grep -q "//go:build"; then
        echo "✓ 已存在：$plugin.go"
        continue
    fi

    # 构造build constraint
    build_tag="//go:build plugin_${plugin} || !plugin_selective"

    # 创建临时文件
    tmp_file="${file}.tmp"

    # 添加build constraint到文件头部
    {
        echo "$build_tag"
        echo ""
        cat "$file"
    } > "$tmp_file"

    # 替换原文件
    mv "$tmp_file" "$file"

    echo "✓ 已添加：$plugin.go"
done

echo ""
echo "完成！所有插件已添加build constraints"
echo ""
echo "使用示例："
echo "  # 默认编译所有插件"
echo "  go build ."
echo ""
echo "  # 只编译SSH和MySQL"
echo "  go build -tags \"plugin_selective,plugin_ssh,plugin_mysql\" ."
echo ""
echo "  # 只编译数据库相关插件"
echo "  go build -tags \"plugin_selective,plugin_mysql,plugin_redis,plugin_mongodb,plugin_postgresql\" ."
