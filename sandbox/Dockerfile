# SAPilot Sandbox — Ubuntu 22.04 + Java/Python/Maven 多语言沙箱
# 用于在隔离环境中编译、运行和动态验证 Java 项目
#
# Build:
#   docker build -t sapilot-sandbox-java:latest \
#     -f sapilot/sandbox/Dockerfile sapilot/sandbox/
#
# Usage (pre-built image, no build at runtime):
#   docker run --name sapilot-{chain_id} \
#     -v /host/project:/project:ro \
#     -e HOST_HTTP_PROXY=http://host.docker.internal:7890 \
#     -d sapilot-sandbox-java:latest

FROM ubuntu:22.04

ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG http_proxy
ARG https_proxy
ARG NO_PROXY
ARG no_proxy

ENV HTTP_PROXY=${HTTP_PROXY} \
    HTTPS_PROXY=${HTTPS_PROXY} \
    http_proxy=${http_proxy} \
    https_proxy=${https_proxy} \
    NO_PROXY=${NO_PROXY} \
    no_proxy=${no_proxy}

LABEL maintainer="SAPilot" \
      description="Java project sandbox for SAPilot dynamic verification" \
      version="2.0"

# ═══════════════════════════════════════════════════════════════════
# 1. USTC 换源
# ═══════════════════════════════════════════════════════════════════
RUN cat > /etc/apt/sources.list << 'SOURCES'
# 默认注释了源码仓库，如有需要可自行取消注释
deb [trusted=yes] http://mirrors.ustc.edu.cn/ubuntu/ jammy main restricted universe multiverse
# deb-src http://mirrors.ustc.edu.cn/ubuntu/ jammy main restricted universe multiverse

deb [trusted=yes] http://mirrors.ustc.edu.cn/ubuntu/ jammy-security main restricted universe multiverse
# deb-src http://mirrors.ustc.edu.cn/ubuntu/ jammy-security main restricted universe multiverse

deb [trusted=yes] http://mirrors.ustc.edu.cn/ubuntu/ jammy-updates main restricted universe multiverse
# deb-src http://mirrors.ustc.edu.cn/ubuntu/ jammy-updates main restricted universe multiverse

deb [trusted=yes] http://mirrors.ustc.edu.cn/ubuntu/ jammy-backports main restricted universe multiverse
# deb-src http://mirrors.ustc.edu.cn/ubuntu/ jammy-backports main restricted universe multiverse

# 预发布软件源，不建议启用
# deb [trusted=yes] http://mirrors.ustc.edu.cn/ubuntu/ jammy-proposed main restricted universe multiverse
# deb-src http://mirrors.ustc.edu.cn/ubuntu/ jammy-proposed main restricted universe multiverse
SOURCES

# ═══════════════════════════════════════════════════════════════════
# 2. apt update，保留缓存
# ═══════════════════════════════════════════════════════════════════
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update

# ═══════════════════════════════════════════════════════════════════
# 3. 调试与运维常见工具
# ═══════════════════════════════════════════════════════════════════
RUN apt-get install -y --no-install-recommends \
    build-essential \
    autoconf \
    pkg-config \
    libtool \
    git \
    curl \
    wget \
    ca-certificates \
    openssh-client \
    bash \
    vim \
    nano \
    jq \
    netcat-openbsd \
    net-tools \
    dnsutils \
    iproute2 \
    lsof \
    tcpdump \
    procps \
    strace \
    htop \
    unzip \
    zip \
    xz-utils \
    xxd

# ═══════════════════════════════════════════════════════════════════
# 4. 安装多语言版本管理器 mise
# ═══════════════════════════════════════════════════════════════════
RUN curl -fsSL https://mise.run | sh

ENV MISE_DATA_DIR=/root/.local/share/mise \
    MISE_CACHE_DIR=/tmp/.mise-cache \
    MISE_HTTP_TIMEOUT=300 \
    LANG=C.UTF-8
ENV PATH="${MISE_DATA_DIR}/shims:/root/.local/bin:${PATH}"

# ═══════════════════════════════════════════════════════════════════
# 4a. Python 环境（mise）
# ═══════════════════════════════════════════════════════════════════
RUN mise use --global python@3.14.6

# 安装 uv 0.11.21
RUN pip install uv==0.11.21

# 安装漏洞 PoC 常见 Python 库（控制数量，保持精简）
RUN pip install --no-cache-dir \
    requests \
    httpx \
    beautifulsoup4 \
    pyyaml

# ═══════════════════════════════════════════════════════════════════
# 4b. Java 环境（mise temurin）
# ═══════════════════════════════════════════════════════════════════
# temurin: Eclipse Adoptium 的 OpenJDK 构建
RUN mise install java@temurin-8.0.492+9 && \
    mise install java@temurin-11.0.31+11 && \
    mise install java@temurin-17.0.19+10 && \
    mise install java@temurin-21.0.11+10.0.LTS

# ═══════════════════════════════════════════════════════════════════
# 4c. Maven（mise）
# ═══════════════════════════════════════════════════════════════════
RUN mise install maven@3.9.16

# ═══════════════════════════════════════════════════════════════════
# 4d. Maven settings with mirror for faster dependency downloads
# ═══════════════════════════════════════════════════════════════════
RUN mkdir -p ~/.m2 && cat > ~/.m2/settings.xml << MAVEN_SETTINGS
<?xml version="1.0" encoding="UTF-8"?>
<settings>
  <mirrors>
    <mirror>
      <id>aliyun-maven</id>
      <name>Aliyun Maven Mirror</name>
      <url>https://maven.aliyun.com/repository/public</url>
      <mirrorOf>central</mirrorOf>
    </mirror>
  </mirrors>
</settings>
MAVEN_SETTINGS

# ═══════════════════════════════════════════════════════════════════
# 4e. 预装 Tomcat 多版本（由 LLM 运行时选择使用哪个版本）
# ═══════════════════════════════════════════════════════════════════
ENV TOMCAT_DIR=/opt/tomcat
RUN mkdir -p ${TOMCAT_DIR}

# 4e-i. Tomcat 8.5.100 (archived)
RUN wget -q https://archive.apache.org/dist/tomcat/tomcat-8/v8.5.100/bin/apache-tomcat-8.5.100.tar.gz \
    && tar xzf apache-tomcat-8.5.100.tar.gz -C ${TOMCAT_DIR} \
    && mv ${TOMCAT_DIR}/apache-tomcat-8.5.100 ${TOMCAT_DIR}/8.5.100 \
    && rm apache-tomcat-8.5.100.tar.gz

# 4e-ii. Tomcat 9.0.118
RUN wget -q https://archive.apache.org/dist/tomcat/tomcat-9/v9.0.118/bin/apache-tomcat-9.0.118.tar.gz \
    && tar xzf apache-tomcat-9.0.118.tar.gz -C ${TOMCAT_DIR} \
    && mv ${TOMCAT_DIR}/apache-tomcat-9.0.118 ${TOMCAT_DIR}/9.0.118 \
    && rm apache-tomcat-9.0.118.tar.gz

# 4e-iii. Tomcat 10.1.55
RUN wget -q https://archive.apache.org/dist/tomcat/tomcat-10/v10.1.55/bin/apache-tomcat-10.1.55.tar.gz \
    && tar xzf apache-tomcat-10.1.55.tar.gz -C ${TOMCAT_DIR} \
    && mv ${TOMCAT_DIR}/apache-tomcat-10.1.55 ${TOMCAT_DIR}/10.1.55 \
    && rm apache-tomcat-10.1.55.tar.gz

# 4e-iv. Tomcat 11.0.22
RUN wget -q https://archive.apache.org/dist/tomcat/tomcat-11/v11.0.22/bin/apache-tomcat-11.0.22.tar.gz \
    && tar xzf apache-tomcat-11.0.22.tar.gz -C ${TOMCAT_DIR} \
    && mv ${TOMCAT_DIR}/apache-tomcat-11.0.22 ${TOMCAT_DIR}/11.0.22 \
    && rm apache-tomcat-11.0.22.tar.gz

# ═══════════════════════════════════════════════════════════════════
# 5. 沙箱入口与项目搭建脚本
# ═══════════════════════════════════════════════════════════════════
WORKDIR /project

COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY scripts/setup-project.sh /usr/local/bin/setup-project.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/setup-project.sh

ENV HTTP_PROXY= \
    HTTPS_PROXY= \
    http_proxy= \
    https_proxy= \
    NO_PROXY= \
    no_proxy=

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["/bin/bash"]
