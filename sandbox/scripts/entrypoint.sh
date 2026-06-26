#!/bin/bash
# SAPilot Sandbox Entrypoint
# 职责：
#   1. 配置 Maven 阿里云镜像（全局 settings.xml）
#   2. 注入宿主机代理（若设置了 HOST_HTTP_PROXY）
#   3. 输出环境信息
#   4. 执行命令（默认 /bin/bash）
set -e

echo "[SAPilot Sandbox] Initializing environment..."
echo "  Date:    $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "  Java:    $(java -version 2>&1 | head -1)"
echo "  Maven:   $(mvn --version 2>&1 | head -1)"
echo "  Python:  $(python3 --version 2>&1)"
echo "  Node: not installed"
echo "  npm: not installed"

# ── Maven 换源（阿里云） ──────────────────────────────────────────
if [ ! -f /root/.m2/settings.xml ]; then
    mkdir -p /root/.m2
    cat > /root/.m2/settings.xml << 'MAVEN_SETTINGS'
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.0.0
                              https://maven.apache.org/xsd/settings-1.0.0.xsd">
  <mirrors>
    <mirror>
      <id>aliyun-maven</id>
      <mirrorOf>central</mirrorOf>
      <name>Aliyun Maven Mirror</name>
      <url>https://maven.aliyun.com/repository/central</url>
    </mirror>
  </mirrors>
</settings>
MAVEN_SETTINGS
    echo "[SAPilot Sandbox] Maven mirror set to Aliyun"
fi

# ── 宿主机代理注入 ──────────────────────────────────────────────
if [ -n "$HOST_HTTP_PROXY" ]; then
    export HTTP_PROXY="$HOST_HTTP_PROXY"
    export HTTPS_PROXY="$HOST_HTTP_PROXY"
    export http_proxy="$HOST_HTTP_PROXY"
    export https_proxy="$HOST_HTTP_PROXY"
    echo "[SAPilot Sandbox] Using host proxy: $HOST_HTTP_PROXY"
fi

echo "[SAPilot Sandbox] Environment ready."

exec "$@"
