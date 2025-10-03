#!/bin/bash

# 修复最后一批linter错误

set -e

echo "=== 修复mongodb.go shadow错误 ==="
# 行399: err := 改为 deadlineErr :=
sed -i 's/if err := conn\.SetDeadline/if deadlineErr := conn.SetDeadline/' plugins/services/mongodb.go
sed -i 's/return "", fmt\.Errorf("设置超时失败: %w", err)/return "", fmt.Errorf("设置超时失败: %w", deadlineErr)/' plugins/services/mongodb.go

# 行404: err := 改为 writeErr :=
sed -i 's/if _, err := conn\.Write(packet); err != nil {/if _, writeErr := conn.Write(packet); writeErr != nil {/' plugins/services/mongodb.go
sed -i 's/return "", fmt\.Errorf("发送查询失败: %w", err)/return "", fmt.Errorf("发送查询失败: %w", writeErr)/' plugins/services/mongodb.go

echo "=== 修复systemdservice.go errcheck错误 ==="
# 行408-410: 添加 _ = 前缀
sed -i '408s/exec\.Command/_ = exec.Command/' plugins/local/systemdservice.go
sed -i '409s/exec\.Command/_ = exec.Command/' plugins/local/systemdservice.go
sed -i '410s/exec\.Command/_ = exec.Command/' plugins/local/systemdservice.go

echo "=== 修复ineffassign错误 - 删除未使用的results赋值 ==="
# crontask.go line 132
sed -i '132s/results = append(results, "已添加anacron任务")/_ = "已添加anacron任务" \/\/ results unused/' plugins/local/crontask.go

# ldpreload.go line 126
sed -i '126s/results = append(results, "已创建 \/etc\/ld.so.preload 配置")/_ = "已创建 \/etc\/ld.so.preload 配置" \/\/ results unused/' plugins/local/ldpreload.go

# shellenv.go line 126
sed -i '126s/results = append(results, "已创建 \/etc\/ld.so.preload 配置")/_ = "已创建 \/etc\/ld.so.preload 配置" \/\/ results unused/' plugins/local/shellenv.go

echo "=== 删除memcached.go中真正未使用的函数 ==="
# 删除3个未使用的函数（行31-128之间）
# 使用ed删除多行内容更可靠
ed -s plugins/services/memcached.go <<EOF
30,128d
w
q
EOF

echo "=== 完成 ==="
