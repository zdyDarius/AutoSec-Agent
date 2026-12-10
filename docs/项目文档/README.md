# AutoSec-Agent 项目文档（模块化）

本目录按**模块**拆解系统实现，每篇文档包含：

- 模块职责与边界
- 关键数据结构 / 接口
- 核心技术点
- 端到端流程（含时序图）
- 代码位置与运维注意事项

---

## 文档索引

| 编号 | 文档 | 内容 |
| --- | --- | --- |
| 01 | [总体架构与运行模式](01-总体架构与运行模式.md) | 分层架构、数据流、本地/Celery、沙箱模式、启动生命周期 |
| 02 | [项目接入与源码安全](02-项目接入与源码安全.md) | Git/压缩包导入、Zip Slip/炸弹防护、技术栈识别、源码归档 |
| 03 | [多智能体编排](03-多智能体编排.md) | LangGraph 状态机、五阶段节点、状态契约、终止与降级 |
| 04 | [静态审计与污点追踪](04-静态审计与污点追踪.md) | 规则引擎、分析单元、污点传播、跨文件、Semgrep、LLM 复核 |
| 05 | [沙箱隔离与动态验证](05-沙箱隔离与动态验证.md) | dataAgent 复用、远程 Docker、只读挂载、无害探针、回收 |
| 06 | [攻击链与补丁生成](06-攻击链与补丁生成.md) | 权限跃迁模型、DAG 组装、Diff 模板、`git apply --check` |
| 07 | [报告生成与导出](07-报告生成与导出.md) | 评分算法、风险等级、报告结构、Markdown/HTML/PDF |
| 08 | [实时日志、SSE 与前端](08-实时日志与前端.md) | 批量落库、Redis/DB 双通道、断线续传、Monaco/VueFlow/ECharts |
| 09 | [数据库设计与 API 契约](09-数据库与API.md) | 表结构、JSONB 契约、SQLite/PG 差异、接口与 RBAC |
| 10 | [部署、配置与运维](10-部署与运维.md) | 本地/远程 Docker/Celery/compose、环境变量、排障、安全基线 |
| 11 | [测试、靶场与验收](11-测试靶场与验收.md) | 测试矩阵、演示结果、验收对照、已知边界 |

另见：

- [开发计划](../开发计划.md)
- [项目 README](../../README.md)

---

## 系统一句话

AutoSec-Agent 是一个面向代码工程的自动化安全评估系统：通过 **LangGraph 多智能体编排**驱动「环境侦察 → 静态审计 → 沙箱动态验证 → 攻击链/补丁 → 报告」五阶段流水线，复用 dataAgent 的 Docker 沙箱实现任务级隔离，输出可复现的漏洞证据、修复补丁与合规报告。

## 关键设计取舍

| 取舍 | 选择 | 原因 |
| --- | --- | --- |
| 存储 | PostgreSQL 单库；本地 SQLite | 源码包/报告二进制走 `BYTEA`/Large Object，避免引入 MinIO |
| 队列 | Celery + Redis；本地进程内降级 | 生产解耦 API 与长耗时任务；开发零依赖可跑 |
| 编排 | LangGraph `StateGraph`；顺序编排降级 | 阶段状态可观测；状态只存可序列化字段 |
| 沙箱 | 复用 `app/sandbox`；本地子进程降级 | 不重写容器管理；无 Docker 时仍可演示 |
| 静态分析 | 内置规则/污点引擎 + 可选 Semgrep | 无外部工具也可用；Semgrep 作为补充粗筛 |
| 动态验证 | 无害探针 + 特征命中才 Verified | 剔除误报；安全红线可审计 |
| 前端 | Vue 3 + Element Plus + Monaco/VueFlow/ECharts | 企业后台 + 专业代码/图/图表能力 |

## 术语表

| 术语 | 含义 |
| --- | --- |
| `sandbox_seq` | 任务级沙箱租户键，传给 dataAgent 的整数 `user_id` |
| `conversation_id` | 即 `assessment_tasks.id`，对应 `/data/<task_id>` 工作区 |
| `Verified` | 动态沙箱探针命中预期特征 |
| `Unverified` | 仅静态疑似，未通过验证（自动降级一级） |
| `TaintNode` | Source → Propagator → Sanitizer → Sink 的污点节点 |
| `Attack DAG` | 漏洞节点与权限跃迁条件组成的有向无环图 |
| `project_archives` | 源码/报告/补丁/证据的单库归档（≤32MB inline，更大 Large Object） |
