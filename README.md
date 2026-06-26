# SAPilot — SAST LLM Pilot

SAPilot 是一个结合 **CodeQL 静态分析** 与 **DeepSeek LLM** 的自动化安全漏洞分析工具。它通过五阶段管道实现从源码扫描到动态 PoC 验证的完整闭环，帮助安全研究人员和开发人员高效发现和验证软件漏洞。

## 功能特性

- **全自动漏洞分析** — 从 CodeQL API 提取到 Docker 动态验证一键执行
- **LLM 智能分类** — DeepSeek 驱动的 API 分类（source/sink/taint-propagator）
- **CodeQL 精准建模** — 根据分类结果动态生成数据流路径查询
- **深度链分析** — 多轮 ReAct 代理分析漏洞链，识别防御措施并尝试绕过
- **动态验证** — 在隔离 Docker 环境中自动执行 PoC 验证漏洞可利用性
- **增量运行** — 支持 resume 模式重用前置阶段结果
- **可重现** — Docker 容器停止而非删除，保留完整元数据供人工审计

## 快速开始

### 前置条件

- Python >= 3.12
- [CodeQL CLI](https://github.com/github/codeql-cli-binaries/releases)（Stage 1 和 3 必需）
- Docker（Stage 5 动态验证必需）
- DeepSeek API Key（Stage 2-5 必需）

### 安装

```bash
# 克隆仓库
git clone <repo-url>
cd SAPilot

# 安装依赖
pip install openai-agents>=0.17.0

# 验证安装
python -m sapilot
```

### 配置 LLM

创建 `.sapilot/config.toml`：

```toml
[llm]
provider = "deepseek"
model = "deepseek-v4-flash"
api_key = "sk-your-api-key-here"
base_url = "https://api.deepseek.com"
```

也可以放在 `~/.sapilot/config.toml` 作为全局配置。确保文件权限为 `chmod 600`。

## 使用示例

### 导入项目

```bash
# 从 ZIP 导入
sapilot --import-project /path/to/project.zip

# 导入并强制覆盖已存在的目录
sapilot --import-project /path/to/project.zip --force

# 导入后会自动创建 CodeQL 数据库
```

### 运行完整分析

```bash
# 完整 5 阶段管道
sapilot --project ./projects/myapp --cwe 078 --language java

# 指定输出目录
sapilot --project ./projects/myapp --cwe 078 -o ./my-output
```

### 选择性运行

```bash
# 只运行前 3 个阶段
sapilot --project ./projects/myapp --cwe 078 --stages 1,2,3

# 只运行单个阶段
sapilot --project ./projects/myapp --cwe 078 --stage 4
```

### 增量运行（Resume）

```bash
# 重用前置阶段结果，仅运行 Stage 4-5
sapilot --project ./projects/myapp --cwe 078 --stages 4,5 --resume

# 指定特定的前置运行
sapilot --project ./projects/myapp --cwe 078 --stages 4,5 --resume 20260705_145006
```

### 限制分析范围

```bash
# 控制各阶段处理的条目数
sapilot --project ./projects/myapp --cwe 078 \
  --top-n-api 100 \
  --top-n-chains 20 \
  --top-n-analyze 5
```

### 动态验证

```bash
# 使用预构建沙箱
sapilot --project ./projects/myapp --cwe 078 \
  --sandbox-image sapilot-sandbox-java:latest

# 使用项目自有镜像
sapilot --project ./projects/myapp --cwe 078 \
  --verification-image jenkins/jenkins:2.571

# 清理保留的容器
sapilot --cleanup-containers
```

## 管道阶段

| 阶段 | 名称 | 功能 | 依赖 |
|------|------|------|------|
| 1 | **API 提取** | 通过 CodeQL 扫描外部 API 调用 | CodeQL CLI |
| 2 | **API 分类** | DeepSeek 分类 API 为 source/sink/taint | DeepSeek API |
| 3 | **CodeQL 建模** | 动态生成数据流路径查询并执行 | CodeQL CLI |
| 4 | **LLM 链分析** | 深度分析每条候选链，生成 PoC 草案 | DeepSeek API |
| 5 | **动态验证** | Docker 环境 PoC 执行与结果验证 | Docker |

### Stage 1：API 提取

通过 CodeQL 查询从目标项目中提取所有外部 API 调用（JDK、Jakarta EE、第三方库），经过过滤和去重后作为后续分析的候选集合。

### Stage 2：API 分类

利用 DeepSeek 对每个 API 进行语义分类：source（数据来源）、sink（数据到达点）、taint_propagator（传播器）或 irrelevant。分类结果按 CWE 独立缓存。

### Stage 3：CodeQL 建模

根据 Stage 2 的分类结果动态生成自定义 CodeQL 查询（MySources/MySinks/MySummaries），执行数据流路径查询，发现 source → sink 的污点传播路径。

### Stage 4：LLM 链分析

对每条候选链，LLM Agent 结合源码上下文进行多轮深度分析：评估危害程度、识别防御措施、尝试绕过、生成结构化 PoC 计划和利用前提。

### Stage 5：动态验证

在 Docker 环境中自动执行 PoC：
- **Phase 1**：环境准备（沙箱或项目 Docker）
- **Phase 2**：PoC 执行与响应分析
- 容器保留供人工复现

## CLI 参数概览

```text
分析参数：
  --project, -p   目标项目路径（必需）
  --cwe, -c       CWE 编号，如 078（必需）
  --language, -l  目标语言，默认 java

管道控制：
  --stages        选择阶段，默认 1,2,3,4,5
  --stage         运行单个阶段
  --resume, -r    增量运行，重用前置结果

Top-N 限制：
  --top-n-api          Stage 1 API 数限制（-1 = 不限）
  --top-n-chains       Stage 3 链数限制
  --top-n-analyze      Stage 4 分析链数限制
  --top-n-verify       Stage 5 验证链数限制

LLM 配置：
  --llm-model          模型名称
  --llm-base-url       API 地址
  --llm-network-retries 网络重试次数

动态验证：
  --sandbox-image      沙箱镜像
  --verification-image 项目 Docker 镜像
  --verification-mode  验证模式（auto / sandbox / project-docker）

完整参数列表请运行：sapilot --help
```

## 内置 CWE

SAPilot 内置了 3 个 CWE 的规则定义：

| CWE | 名称 | Sinks 示例 |
|-----|------|-----------|
| 022 | 路径遍历 | FileInputStream, FileOutputStream, FileWriter, Files.newInputStream |
| 078 | OS 命令注入 | Runtime.exec, ProcessBuilder.start, JSch ChannelExec.setCommand |
| 079 | 跨站脚本 | PrintWriter.println, HttpServletResponse.getWriter, Wicket/Thymeleaf |

CWE 规则定义在 `sapilot/cwe/_registry.py` 中，可通过编程方式扩展。

## 测试

```bash
# 运行所有测试
python -m pytest tests/

# 运行特定测试
python -m pytest tests/test_config.py -v
python -m pytest tests/test_pipeline.py -v

# 运行测试并显示覆盖率
python -m pytest tests/ --cov=sapilot
```

## 测试应用

项目中包含一个 `cwe-test-app` 目标项目，是基于 Java Servlet 的测试应用，包含：
- 8 个真实漏洞（CWE-022 × 2, CWE-078 × 2, CWE-079 × 4）
- 3 个安全对照（假链）

用于评估 SAPilot 各阶段的检测和验证能力。

## 后续开发

### 扩展 CWE

在 `sapilot/cwe/_registry.py` 中添加 `CweDescriptor`，并在 `queries/java/cwe-<ID>/` 下创建对应的 CodeQL 路径查询文件。

### 添加语言支持

实现 `LanguageBase` 子类（参考 `languages/_java.py`），在工厂方法中注册，并在 `queries/` 下创建对应语言的查询。

