#!/bin/bash
# 为所有插件添加build constraints
# 使用方法: ./scripts/add_build_tags.sh

set -e

SERVICES_DIR="plugins/services"
LOCAL_DIR="plugins/local"
WEB_DIR="plugins/web"

# 服务插件列表
SERVICE_PLUGINS=(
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

# 本地插件列表（后渗透工具）
LOCAL_PLUGINS=(
    "avdetect"
    "cleaner"
    "crontask"
    "dcinfo"
    "downloader"
    "envinfo"
    "fileinfo"
    "forwardshell"
    "keylogger"
    "ldpreload"
    "minidump"
    "reverseshell"
    "shellenv"
    "socks5proxy"
    "systemdservice"
    "systeminfo"
    "winregistry"
    "winschtask"
    "winservice"
    "winstartup"
    "winwmi"
)

# Web插件列表
WEB_PLUGINS=(
    "webtitle"
    "webpoc"
)

echo "开始为所有插件添加build constraints..."
echo "策略: //go:build plugin_<name> || !plugin_selective"
echo ""

# 处理服务插件
echo "=== 处理服务插件 (${#SERVICE_PLUGINS[@]}个) ==="
for plugin in "${SERVICE_PLUGINS[@]}"; do
    file="${SERVICES_DIR}/${plugin}.go"

    if [ ! -f "$file" ]; then
        echo "⚠ 跳过：文件不存在 $file"
        continue
    fi

    # 检查是否已有build constraint
    if head -n 1 "$file" | grep -q "//go:build"; then
        echo "✓ 已存在：services/$plugin.go"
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

    echo "✓ 已添加：services/$plugin.go"
done

echo ""
echo "=== 处理本地插件 (${#LOCAL_PLUGINS[@]}个) ==="
for plugin in "${LOCAL_PLUGINS[@]}"; do
    file="${LOCAL_DIR}/${plugin}.go"

    if [ ! -f "$file" ]; then
        echo "⚠ 跳过：文件不存在 $file"
        continue
    fi

    # 检查是否已有build constraint
    if head -n 1 "$file" | grep -q "//go:build"; then
        echo "✓ 已存在：local/$plugin.go"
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

    echo "✓ 已添加：local/$plugin.go"
done

echo ""
echo "=== 处理Web插件 (${#WEB_PLUGINS[@]}个) ==="
for plugin in "${WEB_PLUGINS[@]}"; do
    file="${WEB_DIR}/${plugin}.go"

    if [ ! -f "$file" ]; then
        echo "⚠ 跳过：文件不存在 $file"
        continue
    fi

    # 检查是否已有build constraint
    if head -n 1 "$file" | grep -q "//go:build"; then
        echo "✓ 已存在：web/$plugin.go"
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

    echo "✓ 已添加：web/$plugin.go"
done

echo ""
echo "完成！所有插件已添加build constraints"
echo "  - 服务插件: ${#SERVICE_PLUGINS[@]}个"
echo "  - 本地插件: ${#LOCAL_PLUGINS[@]}个"
echo "  - Web插件: ${#WEB_PLUGINS[@]}个"
echo "  - 总计: $((${#SERVICE_PLUGINS[@]} + ${#LOCAL_PLUGINS[@]} + ${#WEB_PLUGINS[@]}))个"
echo ""
echo "使用示例："
echo "  # 默认编译所有插件"
echo "  go build ."
echo ""
echo "  # 只编译SSH扫描（不含后渗透工具和Web扫描）"
echo "  go build -tags \"plugin_selective,plugin_ssh\" ."
echo ""
echo "  # 编译扫描插件 + Web标题 + 系统信息收集"
echo "  go build -tags \"plugin_selective,plugin_ssh,plugin_mysql,plugin_webtitle,plugin_systeminfo\" ."
echo ""
echo "  # 编译完整Web扫描功能"
echo "  go build -tags \"plugin_selective,plugin_webtitle,plugin_webpoc\" ."
echo ""
echo "  # 只编译后渗透工具"
echo "  go build -tags \"plugin_selective,plugin_minidump,plugin_keylogger,plugin_reverseshell\" ."
