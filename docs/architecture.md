# SAPilot 架构文档

## 目录

1. [项目定位](#1-项目定位)
2. [总体架构](#2-总体架构)
3. [五阶段分析管道](#3-五阶段分析管道)
   - [Stage 1：API 提取](#stage-1-api-提取)
   - [Stage 2：API 分类](#stage-2-api-分类)
   - [Stage 3：CodeQL 建模](#stage-3-codeql-建模)
   - [Stage 4：LLM 链分析](#stage-4-llm-链分析)
   - [Stage 5：动态验证](#stage-5-动态验证)
4. [核心模块详解](#4-核心模块详解)
   - [配置与 CLI](#41-配置与-cli)
   - [状态管理](#42-状态管理)
   - [LLM 集成层](#43-llm-集成层)
   - [CodeQL 集成层](#44-codeql-集成层)
   - [CWE 注册表与守卫](#45-cwe-注册表与守卫)
   - [语言抽象层](#46-语言抽象层)
   - [环境管理器](#47-环境管理器)
   - [代码片段提取](#48-代码片段提取)
5. [数据流与状态流转](#5-数据流与状态流转)
6. [关键设计决策](#6-关键设计决策)
7. [扩展指南](#7-扩展指南)

---

## 1. 项目定位

SAPilot（SAST LLM Pilot）是一个结合**静态分析（CodeQL）** 与 **大语言模型（DeepSeek）** 的自动化安全漏洞分析工具。它通过五阶段管道实现从代码扫描到动态验证的完整闭环：

- **自动化**：从 API 提取到 PoC 验证全流程自动化
- **智能分类**：利用 LLM 理解 API 语义，精准分类 source/sink
- **可重现**：Docker 容器停止而非删除，支持手动复现
- **增量运行**：支持 resume 模式重用中间结果

## 2. 总体架构

```
┌──────────────────────────────────────────────────────────┐
│                        CLI (sapilot)                     │
│              Argument Parser → Config → Analyzer         │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│                    Pipeline Orchestrator                 │
│        按序执行选中的 Stage，每 Stage 独立 run()           │
│             支持 resume 自动复制前置结果                   │
└──────────────────────────────────────────────────────────┘
     │          │          │          │          │
     ▼          ▼          ▼          ▼          ▼
┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐
│ Stage 1 │→│ Stage 2 │→│ Stage 3 │→│ Stage 4 │→│ Stage 5 │
│ API     │ │ API     │ │ CodeQL  │ │ LLM 链  │ │ 动态     │
│  提取   | │ 分类     │ │ 建模    │ │ 分析    │ │ 验证     │
└─────────┘ └─────────┘ └─────────┘ └─────────┘ └─────────┘
     │          │          │          │          │
     ▼          ▼          ▼          ▼          ▼
┌──────────────────────────────────────────────────────────┐
│                    持久化层 (StateStore)                  │
│   JSON 文件：apis.json → chains.json → verify.json        │
│                     CWE 级缓存                            │
└──────────────────────────────────────────────────────────┘
```

### 组件依赖关系

```
sapilot.analyzer (入口)
  ├── sapilot._cli       — 参数解析
  ├── sapilot._config    — 配置管理
  ├── sapilot._logging   — 双通道日志
  ├── sapilot._state     — 状态持久化
  ├── sapilot._project_importer — 项目导入
  │
  ├── sapilot.pipeline.* — 五阶段管道
  │   ├── _base.py       — 抽象基类
  │   ├── _api_extraction.py
  │   ├── _api_classification.py
  │   ├── _codeql_modeling.py
  │   ├── _chain_analysis.py
  │   ├── _dynamic_verification.py
  │   ├── _verification_mode.py
  │   ├── _verification_report.py
  │   └── _output.py     — 报告模板
  │
  ├── sapilot.llm.*      — LLM 集成
  │   ├── _base.py       — 抽象接口
  │   ├── _config.py     — LLM 配置加载
  │   ├── _provider.py   — Agent SDK 初始化
  │   ├── _work.py       — Agent 定义与执行
  │   ├── _prompts.py    — 系统提示词
  │   └── _interaction.py— 会话日志
  │
  ├── sapilot.codeql.*   — CodeQL 集成
  │   ├── _query_builder.py — QLL 动态生成
  │   └── _runner.py     — 查询执行与结果解析
  │
  ├── sapilot.cwe.*      — CWE 规则
  │   ├── _registry.py   — 内置 CWE 注册表
  │   ├── _descriptor.py — CWE 描述符数据类
  │   └── _guard.py      — 角色冲突守卫
  │
  ├── sapilot.languages.*— 语言抽象
  │   ├── _base.py       — 语言接口
  │   └── _java.py       — Java 实现
  │
  ├── sapilot._environment.py — Docker 环境管理
  ├── sapilot._snippet.py     — 源码片段提取
  └── sapilot.queries/   — CodeQL 查询文件 (.ql, .qll)
```

## 3. 五阶段分析管道

### Stage 1：API 提取

**文件**：`pipeline/_api_extraction.py`

**目的**：从目标项目中提取所有外部 API 调用，作为后续分析的候选集合。

**流程**：

1. 通过 `LanguageBase.extract_api_usages()` 调用 CodeQL 查询 `fetch_used_apis.ql`
2. CodeQL 扫描 Java 字节码/源码，提取所有对外部包的调用（JDK、Jakarta EE、第三方库）
3. 返回 CSV 格式的原始 API 记录，包含包名、类名、方法名、参数类型、位置等
4. `ApiFilter` 进行过滤与去重：
   - 排除 `src/test` 目录下的调用
   - 排除黑名单中的类型（`java.util.String` 等）
   - 排除返回值/参数均为原始类型的静态方法调用
   - 按 (kind, package, class, method, parameter_types, param_index) 去重
5. 结果保存为 `ApiRecord` 列表到 `stage1_apis/apis.json`

**依赖**：CodeQL CLI、目标项目的 CodeQL 数据库。

**输出**：`ApiRecord` 列表（包含 api_name, signature, location, package, class_name, 等扩展元数据）

### Stage 2：API 分类

**文件**：`pipeline/_api_classification.py`

**目的**：利用 LLM 将 API 分类为当前 CWE 下的 source / sink / taint_propagator / irrelevant。

**流程**：

1. 加载 Stage 1 的 API 记录，过滤出未分类的条目
2. 检查 CWE 级缓存（`ApiClassificationCache`），复用已有分类结果
3. 分批调用 LLM Agent（`ApiClassifier`），每批默认 30 条
4. LLM 返回结构化输出：每条 API 的 role、confidence、reasoning、sink_args
5. `_apply_role_guard()` 检查 CWE 注册表：若 API 被归类为 sink 但注册表中标记为其他 CWE 的 sink 且非当前 CWE，则降级为 irrelevant
6. 增量保存 — 每批处理后写回 `apis.json`
7. 更新 CWE 级缓存文件：`.cache/<project>/api_classifications.json`

**缓存策略**：CWE 级缓存键包含 `cwe-id::kind:package:class:method:parameter_types:param_index`，确保不同 CWE 的分类互不污染。

**输出**：API 记录更新，添加 classification、classification_confidence、classification_reasoning、classification_cwe_id、sink_args。

### Stage 3：CodeQL 建模

**文件**：`pipeline/_codeql_modeling.py`

**目的**：基于 Stage 2 的分类结果，生成自定义 CodeQL 数据流路径查询，发现 source → sink 的污点传播路径。

**流程**（6 个子阶段）：

1. **QLL 生成**：`CodeqlQueryBuilder` 动态生成：
   - `MySources.qll` — 将 source API 转为 CodeQL source 谓词
   - `MySinks.qll` — 将 sink API 转为 CodeQL sink 谓词（含参数精度匹配）
   - `MySummaries.qll` — 将 taint_propagator 转为 CodeQL summary 谓词
   - `specs.model.yml` — 外部流模型扩展
2. **CWE 查询组装**：复制 CWE 特定的 `.ql` / `.qll` 查询文件（如 `cwe-022-path-query.ql`）到查询包
3. **查询执行**：`codeql database analyze` 运行组装好的查询包，生成 SARIF 格式结果
4. **SARIF 解析**：`CodeqlRunner.parse_sarif_paths()` 提取数据流路径（source → sink 节点序列）
5. **后处理过滤**：
   - 移除经过 `src/test` 目录的路径
   - 移除以 `println`/`print`/`toString`/`equals` 等结尾的平凡 sink（除非被 Stage 2 分类为实际 sink）
   - 移除空路径
6. **API 名富化**：通过 (file, line) 匹配 `ApiRecord`，填充 `api_name`

**输出**：`ChainRecord` 列表到 `stage3_codeql/chains.json`，以及函数/类位置映射到 `enclosing_decls.json`。

### Stage 4：LLM 链分析

**文件**：`pipeline/_chain_analysis.py`（1230 行）

**目的**：对每条候选链，LLM Agent 结合源码上下文进行深度分析，评估危害程度，生成 PoC 草案和利用前提。

**流程**：

1. 加载 Stage 3 的链记录，加上 Stage 1 的 API 记录和函数/类位置映射
2. 对每条链构建分析提示词：
   - 读取 source/sink 及路径节点的 src/main 代码段
   - 包含 CWE 描述、链的元数据
   - 提供函数/类边界信息，精确定位代码上下文
3. LLM Agent（`ChainAnalyzer`）进行 ReAct 式多轮分析（默认最多 40 轮）：
   - 分析数据流路径
   - 识别安全防护措施
   - 尝试绕过分析（通过工具调用获取更多代码信息）
   - 评估可利用性
4. Agent 决定何时停止，输出结构化结果：
   - `is_vulnerable`, `harm_score`, `matches_target_cwe`, `observed_weakness`
   - `explanation`, `evidence_items`, `defenses_identified`, `bypass_analysis`
   - `exploitation_prerequisites`, `poc_steps`, `poc_draft`
5. 输出质量审查 — 迭代优化报告（默认最多 2 轮）
6. 基于链相似度的去重：
   - 函数级去重：若两条链的 source/sink 位于相同函数且路径完全覆盖，合并

**输出**：更新后的 `ChainRecord` 写入 `stage4_llm/`，以及每链的独立 Markdown 报告。

### Stage 5：动态验证

**文件**：`pipeline/_dynamic_verification.py`（+ `_environment.py`, `_verification_mode.py`, `_verification_report.py`）

**目的**：在实际 Docker 环境中执行 PoC 验证漏洞的可利用性。

**两种验证模式**：

| 模式 | 说明 | 适用场景 |
|------|------|---------|
| `sandbox` | 使用预构建沙箱镜像（`sapilot-sandbox-java:latest`） | Java Web 应用、无 Dockerfile 的项目 |
| `project-docker` | 使用项目自带的 Docker 镜像 | 有官方镜像的成熟项目（如 Jenkins） |

**两阶段架构**（LLM Agent 隔离）：

**Phase 1 — 环境设置**：
1. `ModeDecider` Agent 根据项目特征决定验证模式
2. 启停 Docker 容器，挂载项目源码（只读）
3. 运行健康检查确认环境就绪
4. 失败自动重试（默认最多 3 次）

**Phase 2 — PoC 验证**：
1. 执行 HTTP 请求或 exec 命令形式的 PoC
2. 分析响应内容，判断漏洞是否真实触发
3. 失败时可在 Phase 2 内部修复环境问题（无需回退到 Phase 1）
4. 输出 `vulnerability_confirmed`, `confidence`, `evidence`

**容器生命周期**：
- 容器以 `sapilot-{chain_id[:12]}` 命名
- 验证后停止而非删除（支持 `docker start` 恢复）
- 容器元数据记录到 `stage5_verify/env.json`
- 支持 `--cleanup-containers` 批量清理

**输出**：`VerificationRecord` 列表到 `stage5_verify/verify.json`，环境记录到 `env.json`，最终汇总报告。

## 4. 核心模块详解

### 4.1 配置与 CLI

**配置分层**：

```
CLI 参数 (最高优先级)
  ↓
Config 对象 (运行时)
  ↓
.sapilot/config.toml (LLM API Key 等)
  ↓
默认值 (最低优先级)
```

**文件**：
- `_cli.py` — 使用 `argparse` 构建 CLI，参数按功能分组（分析参数、导入模式、输出选项、管道选择、Top-N 限制、LLM 配置、动态验证参数）
- `_config.py` — `Config` 类管理所有运行时配置，自动计算路径（workspace_dir、stage 目录、codeql_db_path），支持 `save()`/`load()` 序列化

**关键路径结构**：

```
output/
  <project_name>/
    .cache/api_classifications.json   ← CWE 级缓存
    stage1_apis/apis.json             ← Stage 1 输出（CWE 共享）
    cwe-<CWE-ID>/
      <run_id>/                       ← 单次运行工作区
        config.json
        stage3_codeql/
          chains.json
        stage4_llm/
          (分析结果, 每链报告)
        stage5_verify/
          verify.json
          env.json
        output/
          (汇总报告)
```

### 4.2 状态管理

**文件**：`_state.py`

三种核心记录类型（均为可序列化数据类）：

| 类型 | 字段 | 生命周期 |
|------|------|---------|
| `ApiRecord` | api_name, signature, location, package, class_name, method_name, return_type, parameter_types, classification, classification_confidence, sink_args 等 | 项目级持久化 |
| `ChainRecord` | source, sink, path, cwe_id, harm_score, is_vulnerable, poc_draft, exploitation_prerequisites 等 | CWE 级持久化 |
| `VerificationRecord` | chain_id, attempt, success, output, evidence, poc_adjusted | CWE 级持久化 |
| `VerificationEnvironmentRecord` | container_id, image, ports, resume_command | CWE 级持久化 |

`StateStore` 提供 `load_apis/save_apis`、`load_chains/save_chains`、`load_verifications/save_verifications` 等接口，以 JSON 文件为后端。

`ApiClassificationCache` 提供 CWE 级 API 分类缓存，避免同一 API 在不同 CWE 间复用分类。

### 4.3 LLM 集成层

**架构层次**：

```
LlmBase (抽象接口)
  └── AgentsLlm (实现，基于 OpenAI Agents SDK)
        ├── ApiClassifier       — Stage 2 API 分类
        ├── ChainAnalyzer       — Stage 4 链分析
        ├── ModeDecider         — Stage 5 模式决策
        ├── EnvironmentSetup    — Stage 5 Phase 1 环境设置
        ├── VulnerabilityVerifier — Stage 5 Phase 2 PoC 验证
        └── ReportReviewer      — Stage 4/5 报告质量审查
```

**关键技术细节**：

- 使用 OpenAI Agents SDK 的 `Agent` + `Runner.run()` 框架
- 所有 Agent 输出使用 Pydantic 模型定义结构化输出（`ClassificationOutput`, `ChainAnalysisOutput`, `SetupPlanOutput`, `VerifyResult`）
- 与 DeepSeek API 兼容：通过 `set_default_openai_client()` 配置 base_url 和 api_key
- 禁用追踪（`set_tracing_disabled()`）
- 网络错误自动重试：`_ensure_success()` 捕获 `ConnectionError` / `httpx.ConnectError` / `ReadTimeout` 等，指数退避重试（默认 3 次，首次等待 10s，每次翻倍）
- 每次 Agent 会话记录完整 JSON 日志到 `logs/llm/<AgentName>[_<sessionId>].json`
- 提示词模板位于 `_prompts.py`，根据 CWE 描述动态构建

### 4.4 CodeQL 集成层

**文件**：

- `_query_builder.py` — 动态 QLL 代码生成

  将 LLM 分类的 API 转换为 CodeQL 谓词。生成的 QLL 文件：
  - `MySources.qll` — source 谓词（支持调用点/参数两种模式）
  - `MySinks.qll` — sink 谓词（支持参数精确匹配）
  - `MySummaries.qll` — taint propagation 谓词
  - `specs.model.yml` — 外部流扩展模型

  **精准匹配策略**：对 sink API 生成形如 `c.getArgument(i) = snk` 的条件，确保只有传递给特定参数的数据流才被视为到达 sink。

- `_runner.py` — 查询执行

  ```
  run_query(query_name)     → CSV 输出（API 提取）
  run_path_query(db, query) → SARIF 输出（数据流路径）
  parse_sarif_paths(sarif) → 路径字典列表
  extract_enclosing_decls() → 函数/类位置映射
  ensure_database()         → 数据库创建/验证
  ```

**内置查询文件**（`queries/java/`）：

| 文件 | 用途 |
|------|------|
| `fetch_used_apis.ql` | Stage 1 API 提取 |
| `fetch_class_locs.ql` | 类位置映射 |
| `fetch_func_locs.ql` | 函数位置映射 |
| `fetch_web_entrypoints.ql` | Web 入口点提取 |
| `cwe-022/cwe-022-path-query.ql` | CWE-022 路径查询 |
| `cwe-078/cwe-078-path-query.ql` | CWE-078 路径查询 |
| `cwe-079/cwe-079-path-query.ql` | CWE-079 路径查询 |

### 4.5 CWE 注册表与守卫

**文件**：`_registry.py`, `_descriptor.py`, `_guard.py`

**当前内置 CWE（3个）**：

- **CWE-022**：路径遍历 — 15+ 个 sink（FileInputStream, FileOutputStream, FileWriter, Files.newInputStream 等）
- **CWE-078**：OS 命令注入 — Runtime.exec, ProcessBuilder.start, JSch ChannelExec.setCommand
- **CWE-079**：跨站脚本 — PrintWriter.println/print, HttpServletResponse.getWriter, Wicket/Thymeleaf

每项 CWE 包含：
- sources / sinks / taint_propagators 列表（每个含 package, class, method, signature）
- sink_args（可选，标记被污染的参数名）

**角色冲突守卫**（`_guard.py`）：
- 当 LLM 将某 API 归类为 sink，但 CWE 注册表显示该 API 属于其他 CWE 而非当前 CWE 时，自动降级为 irrelevant
- 该守卫是保守的：未在注册表中的 API 不会被降级

### 4.6 语言抽象层

**文件**：`languages/_base.py`, `languages/_java.py`

**接口**：

```python
class LanguageBase(ABC):
    name                    # 语言标识 "java"
    source_extensions       # 源码扩展名 {".java"}
    extract_blacklisted_types # 提取黑名单
    trivial_return_types    # 平凡返回类型
    get_codeql_create_cmd() # CodeQL 数据库创建命令
    extract_api_usages()    # API 提取（核心方法）
```

**Java 实现特点**：
- 仅支持 CodeQL 提取路径（不支持直接源码扫描）
- 内置黑名单：`java.util.String`, `java.util.List` 等
- 内置平凡类型：`void`, `int`, `long`, `boolean`, `Integer` 等
- 支持自动发现项目内部包，过滤掉内部 API

### 4.7 环境管理器

**文件**：`_environment.py`（约 500 行）

Docker 生命周期管理：

| 方法 | 功能 |
|------|------|
| `setup_environment()` | 根据 LLM 计划拉取/构建镜像并启动容器 |
| `start_sandbox()` | 使用预构建沙箱镜像（自定义 entrypoint） |
| `start_prebuilt_image()` | 使用项目自身的镜像（保留原始 entrypoint） |
| `execute_poc()` | 执行 HTTP 或 exec 类型的 PoC |
| `stop_container()` | 停止容器（保留元数据） |
| `exec_in_container()` | 在容器内执行命令 |
| `teardown()` / `teardown_all()` | 停止所有活跃容器 |

HTTP 执行能力：
- 支持 GET/POST/PUT 等方法
- 自动处理 URL 编码、Cookies、multipart/form-data
- JSON 和 form 格式的 body 编码
- 健康检查轮询
- 容器端口分配与解析（Docker-assigned 随机端口）

### 4.8 代码片段提取

**文件**：`_snippet.py`

`read_snippet()` 函数为 LLM 提供源码上下文：

- 解析文件路径（支持 `project_root/file` 和 `project_root/src/main/java/file`）
- 读取目标行上下 3 行（默认）的源码
- 支持函数/类边界裁剪（使用 `enclosing_decls.json`）
- 格式化输出包含嵌套类/函数声明结构
- `merge_path_nodes()` 合并同位置重复节点

## 5. 数据流与状态流转

### 数据流向图

```
原始项目
  │
  ▼ Stage 1 (CodeQL)
  ┌────────────────────────────────────────┐
  │ ApiRecord[]                            │
  │  [{api_name, signature, location,      │
  │    package, class_name, method_name,   │
  │    return_type, parameter_types, ...}] │
  └────────────────┬───────────────────────┘
                   │
  ▼ Stage 2 (LLM)  │ 分类 enrichment
  ┌────────────────────────────────────────┐
  │ ApiRecord[] (enhanced)                 │
  │  [{..., classification: "source",     │
  │    classification_confidence: 0.95,    │
  │    sink_args: [...],                   │
  │    classification_cwe_id: "022"}]      │
  └────────────────┬───────────────────────┘
                   │
  ▼ Stage 3 (CodeQL)
  ┌────────────────────────────────────────┐
  │ ChainRecord[]                          │
  │  [{source: {api_name, file, line},     │
  │    sink: {...},                        │
  │    path: [{file, line, message}, ...], │
  │    cwe_id: "022",                      │
  │    status: "modeled"}]                 │
  │ + enclosing_decls.json                 │
  └────────────────┬───────────────────────┘
                   │
  ▼ Stage 4 (LLM)
  ┌────────────────────────────────────────┐
  │ ChainRecord[] (enriched)               │
  │  [{..., harm_score: 7.5,              │
  │    is_vulnerable: true,                │
  │    poc_draft: "...",                   │
  │    exploitation_prerequisites: {...},  │
  │    poc_steps: [...],                   │
  │    evidence_items: [...]}]             │
  └────────────────┬───────────────────────┘
                   │
  ▼ Stage 5 (Docker)
  ┌────────────────────────────────────────┐
  │ VerificationRecord[]                   │
  │  [{chain_id, attempt, success,        │
  │    output, evidence, status_code,      │
  │    poc_method, poc_url}]               │
  │ + VerificationEnvironmentRecord[]     │
  │ + 最终汇总报告                          │
  └────────────────────────────────────────┘
```

### Resume 机制

当指定 `--stages 4,5 --resume` 时：
1. 自动查找最新运行目录（或指定 run_id）
2. 复制前置阶段结果：`stage3_codeql/chains.json`（若 min_stage > 3）和 `stage4_llm/`（若 min_stage > 4）
3. 在当前运行目录中运行选中的阶段
4. 源运行目录保持不变

## 6. 关键设计决策

### 6.1 为什么不用 mock LLM？

Stage 2–5 都需要 LLM 进行语义理解、代码分析和决策，mock 模式无法提供有意义的输出。因此 Stage 2 强制要求配置 DeepSeek。

### 6.2 为什么使用 OpenAI Agents SDK 而非直接调用 API？

- 内置 ReAct 代理循环和工具调用
- 结构化输出（Pydantic）保证格式一致
- 流式处理和中间状态管理
- 灵活的 Agent 编排能力

### 6.3 CWE 级缓存设计

API 的角色分类是 CWE 相关的：同一 `File.length()` 方法对 CWE-022（路径遍历）是 sink，对 CWE-078（命令注入）可能 irrelevant。缓存键包含 CWE ID，确保跨 CWE 分析时互不干扰。

### 6.4 容器保留策略

验证完成后容器停止但不删除，保留完整元数据（container_id、端口映射、启动命令）。这允许：
- 人工复现验证结果
- 调试失败的 PoC
- 审计分析过程

### 6.5 LLM 的双重角色

LLM 在管道中承担两种不同角色：
- **分类器**（Stage 2）：批量处理大量 API，仅需分类能力
- **安全分析专家**（Stage 4–5）：深度分析代码、执行工具调用、做出复杂判断

两者使用不同的提示词和 Agent 配置，互不混淆。

## 7. 扩展指南

### 添加新的 CWE

1. 在 `cwe/_registry.py` 中添加 `CweDescriptor` 条目（sources、sinks、taint_propagators）
2. 在 `queries/java/cwe-<ID>/` 下创建路径查询文件：
   - `cwe-<ID>-path-query.ql` — 主查询入口
   - `MyCwe<ID>Query.qll` — 查询辅助模块，引入 MySources/MySinks 等
3. （可选）更新 LLM 提示词 `llm/_prompts.py` 添加 CWE 特定上下文

### 添加新的语言

1. 创建 `languages/_<lang>.py`，继承 `LanguageBase`
2. 实现所有抽象方法（name, source_extensions, trivial_return_types, get_codeql_create_cmd, extract_api_usages）
3. 在 `LanguageBase.get_language()` 工厂方法中注册
4. 在 `queries/` 下创建对应语言的查询目录和查询文件

### 添加新的 CodeQL 查询

1. 在 `queries/<language>/` 下创建 `.ql` 文件
2. 通过 `CodeqlRunner.run_query()` 执行
3. 通过 `CodeqlRunner.parse_csv()` 或 `parse_sarif_paths()` 解析结果

### 添加新的验证模式

1. 在 `_environment.py` 中添加容器启动方法
2. 更新 `_verification_mode.py` 增加模式选项
3. 在 `_cli.py` 中添加对应命令行参数
4. 更新 LLM 提示词以支持新模式决策

---

*本文档对应 SAPilot v0.1.0，最后更新于 2026-07-08。*
