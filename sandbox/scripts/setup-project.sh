#!/bin/bash
# SAPilot Sandbox — Phase 1: 项目环境搭建
# 用法: setup-project.sh [project-path]
#
# 自动检测项目构建方式并执行编译。
# 支持: Maven (pom.xml), Gradle (build.gradle), npm (package.json)
set -e

PROJECT_PATH="${1:-/project}"
cd "$PROJECT_PATH"

echo "[SAPilot] Phase 1: Setting up project environment..."
echo "  Project: $PROJECT_PATH"

# 列出项目顶层结构（辅助 LLM 决策）
echo "  --- Project structure (top 3 levels) ---"
find . -maxdepth 3 -not -path './target/*' -not -path './node_modules/*' \
       -not -path './.git/*' -not -path './.*' | head -60
echo "  ---"

# 检测构建工具
BUILD_TOOL=""
if [ -f "pom.xml" ]; then
    BUILD_TOOL="maven"
elif [ -f "build.gradle" ] || [ -f "build.gradle.kts" ]; then
    BUILD_TOOL="gradle"
elif [ -f "package.json" ]; then
    BUILD_TOOL="npm"
elif [ -f "Makefile" ]; then
    BUILD_TOOL="make"
fi

if [ -z "$BUILD_TOOL" ]; then
    echo "[SAPilot] No recognized build tool found. Skipping compilation."
    exit 0
fi

echo "[SAPilot] Build tool detected: $BUILD_TOOL"

case "$BUILD_TOOL" in
    maven)
        echo "[SAPilot] Running: mvn compile -DskipTests -q"
        mvn compile -DskipTests -q 2>&1 || {
            echo "[SAPilot] Maven compile failed, trying offline mode..."
            mvn compile -DskipTests -q -o 2>&1 || true
        }
        ;;
    gradle)
        echo "[SAPilot] Running: gradle build -x test"
        gradle build -x test 2>&1 || true
        ;;
    npm)
        echo "[SAPilot] Running: npm install"
        npm install 2>&1 || true
        ;;
    make)
        echo "[SAPilot] Running: make"
        make 2>&1 || true
        ;;
esac

echo "[SAPilot] Phase 1 complete."
