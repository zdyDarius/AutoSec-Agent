# AutoSec-Agent · 自动化安全评估系统

面向代码工程的端到端自动化安全评估系统：**多智能体协同 + 容器化安全沙箱 + 动态无害 PoC 验证 + 攻击链推演 + 修复补丁与合规报告**。

> 当前仓库同时支持两种运行方式：
> - **本地开发模式**（默认）：SQLite + 进程内任务执行 + 本地子进程沙箱，无需 Docker/Redis/PostgreSQL 即可跑通完整演示链路。
> - **生产模式**：PostgreSQL + Redis + Celery + 复用 dataAgent `app/sandbox` 的 Docker 沙箱。

---

## 界面

> 截图为本地模式（SQLite + 本地子进程沙箱）真实运行，评估对象 `benchmarks/vuln-user-node`。

**项目概览大盘** — 接入工程、评估中任务、高危漏洞、动态验证率四项指标；左侧风险等级分布，右侧漏洞类型与严重度。

![项目概览大盘](docs/screenshots/dashboard.png)

**安全评估工作台** — 五阶段流水线（侦察 → 静态审计 → 动态验证 → 攻击链 → 报告）、漏洞列表、污点轨迹与命中代码、实时执行终端。

![安全评估工作台](docs/screenshots/workbench.png)

**安全报告中心** — 综合评分与四格风险统计、报告全文（概览 / 评分 / 漏洞证据链 / 攻击链 / 整改清单），支持 PDF、HTML、Markdown 导出。

![安全报告中心](docs/screenshots/report.png)

**报告归档** — 已完成评估的汇总列表，可逐条在线预览或直接导出。

![报告归档](docs/screenshots/reports.png)

---

## 1. 功能总览

| 模块 | 能力 |
| --- | --- |
| 项目接入 | Git 克隆 / ZIP·TAR 源码包上传；Zip Slip、Zip Bomb、路径穿越校验；技术栈与依赖自动识别 |
| 环境侦察 | 特征文件解析、启动命令与端口推断、路由与测试账号提取 |
| 静态审计 | 内置多语言规则引擎（SQLi / RCE / IDOR / 文件上传 / 反序列化 / 密钥泄露 / 路径遍历）+ 轻量跨文件污点追踪 + 可选 Semgrep |
| 动态验证 | 沙箱内拉起目标服务，发送无害探针；命中特征才转 `Verified`，否则降级为疑似 |
| 攻击链推演 | 基于权限跃迁规则组装 DAG（未授权 → 用户 → 管理员 → Root） |
| 补丁生成 | 按漏洞类别生成 Unified Diff，`git apply --check` 校验 |
| 实时监控 | Agents 阶段步进 + SSE 实时日志 + CPU/内存指标 + `Last-Event-ID` 断线续传 |
| 报告中心 | 安全评分、风险大盘、漏洞证据链、攻击链、整改清单；PDF / HTML / Markdown 导出 |
| 权限 | JWT + RBAC：安全工程师 / 研发人员 / 系统管理员 |

## 2. 目录结构

```
AutoSec-Agent/
├── backend/                     FastAPI + Celery + 审计引擎
│   ├── autosec/
│   │   ├── api/                 auth / dashboard / projects / tasks / reports / system
│   │   ├── services/
│   │   │   ├── agents/          recon / audit / poc / exploit / patch / report
│   │   │   ├── scanner/         规则引擎、污点追踪、Semgrep
│   │   │   ├── sandbox/         local 子进程沙箱 + dataAgent Docker 适配器
│   │   │   ├── pipeline.py      五阶段编排
│   │   │   ├── runner.py        本地/Celery 任务投递
│   │   │   └── task_logs.py     批量落库 + SSE 实时总线
│   │   ├── models.py            与文档 DDL 对齐的 ORM
│   │   └── main.py
│   ├── sql/init.sql             PostgreSQL 生产 DDL
│   └── tests/
├── frontend/                    Vue 3 + TS + Element Plus + Tailwind
│   └── src/
│       ├── views/               Dashboard / Workbench / ReportCenter / SandboxSettings
│       ├── components/          PipelineStepper / LogTerminal / TaintCodeViewer / PatchDiffViewer / AttackGraph
│       ├── composables/         useTaskStream（SSE 自动重连）
│       └── stores/              authStore / workbenchStore
├── benchmarks/
│   ├── vuln-user-node/          标准靶场 B：IDOR + SQLi + 硬编码密钥（可本地直接跑）
│   └── vuln-shop-java/          标准靶场 A：SQLi + 文件上传 RCE（Spring Boot）
├── deploy/                      docker-compose / sandbox 镜像 / nginx
├── scripts/run_demo.py          端到端演示脚本
└── docs/开发计划.md             详细开发计划与测试步骤
```

## 2.1 模块化项目文档

按模块拆解的技术文档（架构、编排、扫描、沙箱、攻击链、报告、SSE/前端、数据库/API、部署、验收）：

- [项目文档索引](docs/项目文档/README.md)
- [总体架构与运行模式](docs/项目文档/01-总体架构与运行模式.md)
- [静态审计与污点追踪](docs/项目文档/04-静态审计与污点追踪.md)
- [沙箱隔离与动态验证](docs/项目文档/05-沙箱隔离与动态验证.md)
- [部署、配置与运维](docs/项目文档/10-部署与运维.md)

## 3. 本地快速启动（无需 Docker / Redis / PostgreSQL）

环境要求：**Python ≥3.11（推荐 3.13）、Node.js ≥22（靶场使用内置 `node:sqlite`）、npm**。`uv` 可选。

```bash
# 1. 后端依赖
cd backend
uv venv --python 3.13 .venv
uv pip install -e ".[test]"
# 未安装 uv：python3.13 -m venv .venv && .venv/bin/pip install -e ".[test]"

# 2. 前端依赖
cd ../frontend
npm install

# 3. 启动后端（终端 A）
cd ../backend
.venv/bin/python main.py
# 等价写法：.venv/bin/uvicorn autosec.main:app --host 127.0.0.1 --port 8000

# 4. 启动前端（终端 B）
cd frontend
npm run dev
```

访问 <http://127.0.0.1:5173>，演示账号：

| 用户名 | 密码 | 角色 |
| --- | --- | --- |
| `engineer` | `engineer123` | 安全工程师 |
| `developer` | `dev123` | 研发人员 |
| `admin` | `admin123` | 系统管理员 |

> 首次启动会自动创建 SQLite 数据库 `var/autosec.db` 与三个账号。
> 未配置 LLM API Key 时，系统自动使用规则引擎与模板补丁，评估流程不会中断。

### 3.1 一键跑通端到端演示

先启动后端，然后：

```bash
backend/.venv/bin/python scripts/run_demo.py \
  --project-dir benchmarks/vuln-user-node \
  --base-url http://127.0.0.1:8000
```

脚本会完成：上传源码 → 启动五阶段评估 → 等待完成 → 输出漏洞、攻击链与报告摘要。
也可以在前端「新建评估项目」上传 `benchmarks/vuln-user-node` 的压缩包，随后进入工作台观察 SSE 日志与攻击拓扑。

### 3.2 构建前端并由后端托管（单端口演示）

```bash
cd frontend && npm run build
cd ../backend && .venv/bin/uvicorn autosec.main:app --host 0.0.0.0 --port 8000
# 访问 http://127.0.0.1:8000
```

`autosec/main.py` 检测到 `frontend/dist` 后会自动托管 SPA（History 模式回退到 `index.html`）。

## 4. 生产部署（PostgreSQL + Redis + Celery + Docker 沙箱）

```bash
# 1. 构建沙箱镜像（含 python3 / node22 / JDK / maven / go / semgrep）
docker build -t dataagent-sandbox:latest deploy/sandbox

# 2. 准备环境
cp deploy/.env.example deploy/.env
# 必填：AUTOSEC_DATA_DIR 为宿主机 deploy/data 的绝对路径
#       DATAAGENT_ROOT 为 dataAgent 仓库绝对路径（含 app/sandbox）
# 可选：AUTOSEC_LLM_API_KEY

# 3. 启动
cd deploy && docker compose up -d --build
# 前端 http://localhost:8080 · API http://localhost:8000/docs
```

生产拓扑：`autosec-frontend`（Nginx）→ `autosec-api`（FastAPI ×4）→ Celery `autosec-worker` → Docker Engine（`/var/run/docker.sock`）→ 任务容器。

### 4.1 与 dataAgent 共用 Redis 的隔离约定

| 用途 | 逻辑库 | 键前缀 |
| --- | --- | --- |
| Celery broker | `db 5` | `celery:*` |
| SSE 实时广播 | `db 6` | `autosec:logs:*` |
| 沙箱归属租约 | `db 3` | `dataagent:sandbox:autosec:*` |

- `AUTOSEC_SANDBOX_NAMESPACE=autosec`，与 dataAgent 的 `local` 不同，避免容器/卷被误认领/回收。
- Redis 必须设置 `maxmemory-policy noeviction`（compose 已配置）。
- 生产环境不要跨主机共用 Redis：Celery 对 RTT 敏感，公网抖动会导致任务重复执行。

## 5. 配置项

所有后端配置使用 `AUTOSEC_` 前缀（环境变量或 `backend/.env`）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AUTOSEC_DATABASE_URL` | `sqlite+aiosqlite:///var/autosec.db` | 生产填 `postgresql+asyncpg://...` |
| `AUTOSEC_REDIS_URL` | 空 | 留空则使用本地模式（进程内总线/执行） |
| `AUTOSEC_EXECUTION_MODE` | `local` | `local` / `celery` |
| `AUTOSEC_ORCHESTRATOR` | `langgraph` | `langgraph` 状态机 / `sequential` 降级编排 |
| `AUTOSEC_SANDBOX_MODE` | `auto` | `auto` / `docker` / `local` |
| `AUTOSEC_DOCKER_HOST` | 空 | 远程 Docker，例如 `ssh://root@your-docker-host` |
| `AUTOSEC_REMOTE_PROJECT_ROOT` | `/opt/autosec/projects` | ssh 远程 Docker 时源码同步到远端的目录 |
| `AUTOSEC_DOCKER_PROJECT_HOST_ROOT` | 空 | 非 ssh 远程 Docker 时宿主机的 `projects` 绝对路径 |
| `AUTOSEC_DATAAGENT_ROOT` | 自动探测 | 含 `app/sandbox` 的 dataAgent 仓库 |
| `AUTOSEC_SANDBOX_NAMESPACE` | `autosec` | 容器名/卷名/租约键命名空间 |
| `AUTOSEC_LLM_BASE_URL` / `_API_KEY` / `_MODEL` | - | OpenAI 兼容接口；Key 为空走离线规则引擎 |
| `AUTOSEC_JWT_SECRET` | 开发默认值 | 生产必须替换 |
| `AUTOSEC_MAX_UPLOAD_BYTES` | 500MB | 压缩包解压后总大小上限 |
| `AUTOSEC_DOCKER_PROJECT_HOST_ROOT` | 空 | Docker 部署时宿主机 `projects` 目录绝对路径 |

`backend/.env.example` 提供了完整示例。

### 5.1 使用远程 Docker（ssh）

当 Docker 守护进程不在本机时（例如 `ssh://root@your-docker-host`），沙箱无法直接 bind mount 本机源码目录，系统会：

1. 通过 `rsync -a --delete` 把项目源码同步到远端 `AUTOSEC_REMOTE_PROJECT_ROOT/<project_id>`；
2. 把该远端路径以 `:ro` 挂到任务容器 `/workspace`；
3. 动态验证探针在容器内使用 Python 标准库执行（远端 `dataagent-sandbox` 镜像无需 curl）。

前置条件：本机到目标主机 **SSH 免密可用**、本机安装 `rsync`、远端已存在沙箱镜像。

```bash
# backend/.env
AUTOSEC_SANDBOX_MODE=docker
AUTOSEC_DOCKER_HOST=ssh://root@your-docker-host
AUTOSEC_REMOTE_PROJECT_ROOT=/opt/autosec/projects
AUTOSEC_SANDBOX_IMAGE=dataagent-sandbox:latest
AUTOSEC_SANDBOX_NAMESPACE=autosec
```

> 远程 Docker 模式下，任务容器与命名卷仍按 `autosec` 命名空间隔离；任务结束会删除容器与卷，已同步的源码目录保留在远端便于复跑。

## 6. 评估流水线

编排层默认使用 **LangGraph `StateGraph`**（状态仅含可序列化字段，节点按 `task_id` 重新加载上下文；
`AUTOSEC_ORCHESTRATOR=sequential` 可降级为等价顺序编排）：

```
created
  └─ recon          ReconAgent：识别语言/框架/依赖/启动命令/端口/测试账号
  └─ code_audit     CodeAuditAgent：Semgrep 粗筛 + 规则引擎 + 跨文件污点追踪
  └─ poc_verify     PoCVerifyAgent：沙箱拉起服务 → 无害探针 → Verified / 降级
  └─ exploit_chain  ExploitPatchAgent：权限跃迁 DAG + Diff 补丁 + git apply --check
  └─ report_gen     ReportAgent：评分、风险等级、Markdown/JSON 报告归档
completed
```

终止任务：`POST /api/v1/tasks/{id}/stop` 会置 `stopped`、写 Redis 终止标志、取消本地任务；Agent 在每个探针前检查标志，沙箱立即回收，已入库的漏洞与日志保留。

### 6.1 安全评分

基准 100 分；`Verified` 极高危 −25、高危 −15、中危 −8；`Unverified` 减半。最低 0 分。
风险等级：存在已验证极高危 → `critical`；已验证高危 → `high`；中危 → `medium`；否则 `safe`。

### 6.2 无害验证红线

- SQL 注入仅使用 `SELECT 1/version()`、布尔/时间盲注；
- RCE 仅回显随机 Token；
- 文件上传仅写入测试文本；
- 越权仅读取预置测试账号数据；
- 禁止修改/删除系统文件、外连公网、持久化。

## 7. API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/v1/auth/login` | 登录，返回 JWT |
| GET | `/api/v1/dashboard/stats` | 全局态势统计 |
| POST | `/api/v1/projects` | 新建项目并启动评估（multipart） |
| GET | `/api/v1/projects` | 项目列表（分页/状态/关键字） |
| GET | `/api/v1/projects/{id}/file?path=` | 源码预览（Monaco） |
| GET | `/api/v1/projects/{id}/archive` | 原始源码包流式下载 |
| GET | `/api/v1/tasks/{id}` | 任务详情 + 阶段耗时 + 指标 |
| GET | `/api/v1/tasks/{id}/stream` | SSE 实时日志（支持 `Last-Event-ID`） |
| POST | `/api/v1/tasks/{id}/stop` | 终止任务并回收沙箱 |
| GET | `/api/v1/tasks/{id}/vulnerabilities` | 漏洞列表（可按状态/等级/类型过滤） |
| GET | `/api/v1/tasks/{id}/attack-chains` | 攻击链 DAG |
| GET | `/api/v1/tasks/{id}/report` | 结构化 JSON + Markdown |
| GET | `/api/v1/tasks/{id}/report/export?format=pdf\|html\|md` | 报告导出 |
| GET/PUT | `/api/v1/system/configs` | 系统配置（仅 admin） |

完整交互式文档：<http://127.0.0.1:8000/docs>。

## 8. 测试

```bash
cd backend && .venv/bin/pytest -q
cd frontend && npm run build
```

覆盖：Zip Slip/路径穿越、技术栈识别、IDOR/SQLi/密钥规则、参数化查询与归属校验的误报抑制、MyBatis `${}`、Diff 补丁生成与 `git apply --check`、评分算法、报告章节、认证/RBAC/项目上传/源码读取/任务终止/系统配置。

## 9. 标准靶场

| 靶场 | 技术栈 | 预置漏洞 |
| --- | --- | --- |
| `benchmarks/vuln-user-node` | Node 22 + Express + `node:sqlite` + HMAC-JWT | IDOR（已验证）、SQLi（已验证）、硬编码 JWT/AWS 密钥（已验证）+ 参数化查询干扰项 |
| `benchmarks/vuln-shop-java` | Java 17 + Spring Boot 2.7 + JdbcTemplate + H2 | 订单查询 SQLi、后台任意文件上传、`#{userId}` 干扰项 |

Node 靶场可直接在本地演示；Java 靶场需 Maven 或使用其 Dockerfile 构建。

## 10. 已知边界

1. **本地沙箱 ≠ 安全隔离**：本地模式仅用于开发演示，生产必须 `AUTOSEC_SANDBOX_MODE=docker`。
2. **Docker 模式依赖 dataAgent**：需设置 `AUTOSEC_DATAAGENT_ROOT`，并确保沙箱镜像已构建；只读源码挂载路径需通过 `AUTOSEC_DOCKER_PROJECT_HOST_ROOT` 正确翻译到宿主机路径。
3. **离线 LLM 降级**：未配置 API Key 时使用规则引擎，语义推理与自然语言摘要能力弱于在线模型，但漏洞发现/验证/补丁链路完整。
4. **PDF 导出**：优先使用 WeasyPrint（可选依赖 `pip install -e ".[pdf]"`），缺失时自动回退 ReportLab + 中文字体。
5. **Java 靶场**：本地无 Maven/JDK 时不参与端到端演示；Node 靶场覆盖了完整验证链路。
