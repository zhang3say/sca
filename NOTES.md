# Teaching Notes & User Preferences

## Learner Profile
- **角色定位**：全场景现代化 SCA 产品矩阵总架构师 + 核心研发负责人（**1 人架构师 + AI Coding Agents** 精锐研发模式）。
- **技术栈与交付**：后端主力 **Go + Python**；产品第一天起原生兼容 **公有云 SaaS 多租户 / Hybrid Runner / Air-Gapped 极简私有化** 双模交付。
- **起跑线**：从 0 到 1 启动新产品，已完成 Phase 1–3（`0001–0022`）全部 SCA 领域内核与商业策略学习，当前主攻 Phase 4 产品架构与工程技术设计（模式 A：纯课程 + Ref 速查卡）。
- **核心哲学**：自研核心架构与高价值壁垒 + 「站在巨人肩膀上、不重复造轮子」（科学整合顶级商用合规开源底座，借鉴全球商业标杆）。

## Teaching Preferences
- **视角**：架构师与核心研发双重视角——每课围绕「底层原理/数据结构 + 开源底座/商业标杆对标 + 选型权衡实战」展开。
- **单次时长**：15–20 分钟，短小精悍，聚焦一个高杠杆核心技能/架构决策。
- **语言与环境**：中文授课；工作在 WSL2 (`Ubuntu`) 环境，所有文件路径链接须使用 `file://wsl.localhost/Ubuntu/...` 格式，正文中路径展示用 `\\wsl.localhost\Ubuntu\...`。
- **商用合规硬约束**：所有开源选型讨论必须标明精确许可证及商用闭源边界（严守 Apache-2.0 / MIT / BSD / PG 优先，规避 GPL / AGPL / BSL / SSPL / RSALv2 陷阱）。

## Curriculum Master Blueprint (`index.html` · 4 Phases · 7 Chapters · 27 Lessons)

### Phase 1：统一底座架构（当前主攻 · 1–3 个月）
- **Ch 01 总体架构与开源边界**：
  - `0001` 第三代 SCA 四层解耦架构与「借力 vs 自研」边界划分（已发布）
  - `0002` 统一中间表示（Layer 2 IR）设计：PURL 为何淘汰 CPE 与 CycloneDX 1.7 图模型（已发布；配套 Ref 02 数据字典）
- **Ch 02 多语言与全形态采集提取引擎（L1）**：
  - `0003` 源码依赖解析的底层真相：Manifest、Lockfile 与构建期解析陷阱（已发布）
  - `0004` 开源提取底座源码级拆解：OSV-SCALIBR、Syft、cdxgen 与 ORT 组合编排（已发布；配套 Ref 03 速查卡）
  - `0005` 容器镜像、OS 发行版与制品分层采集原理（已发布；已扩展 Ref 03 Section 05）
  - `0006` 高并发多触点采集架构：AI Agent、IDE、PR 门禁与异步持续重算（已发布；已扩展 Ref 03 Section 06）
- **Ch 03 漏洞情报底座与精确匹配引擎（L3）**：
  - `0007` OSV Schema 与多源漏洞汇聚去重架构（OSV / GHSA / NVD / 发行版）（已发布；已启 Ref 04 情报与许可矩阵）
  - `0008` 生态原生版本区间语义引擎：SemVer、Maven、PEP 440、Debian EVR 与 VERS（已发布；已扩展 Ref 04 第 03 节）
  - `0009` 离线/私有化漏洞库分发、增量更新与高并发匹配索引设计（已发布；已扩展 Ref 04 第 04 节）
  - `0010` 开源许可证合规引擎与传染性兼容性推理（已发布；已扩展 Ref 04 第 05 节 · Phase 1 收官）

### Phase 2：第三代核心壁垒与 AI 时代供应链安全（3–9 个月）
- **Ch 04 可达性分析、智能降噪与安全修复（L4）**：
  - `0011` 静态函数级可达性（Call Graph）底层原理与跨语言工程挑战（已发布；已启 Ref 05 可达与修复矩阵）
  - `0012` 动态运行时可达性与容器裁剪：用真实执行上下文击穿误报（已发布；已扩展 Ref 05 第 03 节）
  - `0013` 超越 CVSS：EPSS、CISA KEV 与 VEX（OpenVEX / CycloneDX / CSAF）协同降噪（已发布；已扩展 Ref 05 第 04 节）
  - `0014` 无破坏性自动修复与升级路径求解器（Guided Remediation）（已发布；已扩展 Ref 05 第 05 节 · Ch 04 收官）
- **Ch 05 投毒防御、同源检测与 AI 时代供应链安全**：
  - `0015` 恶意包与供应链投毒检测引擎（对标 Socket.dev）（已发布；已启 Ref 06 投毒/二进制/AI 矩阵）
  - `0016` 开源代码片段同源检测与无源码二进制 SCA 底层原理（已发布并按实证开源/专利审计订正；已同步 Ref 06 第 03 节与学习记录 `0004`）
  - `0017` AI-BOM 统一建模：模型权重、数据集与推理框架血缘（CycloneDX ML-BOM / SPDX 3.0）（已发布；已扩展 Ref 06 第 04 节）
  - `0018` 模型序列化安全与恶意载荷扫描（Pickle RCE vs Safetensors）（已发布；已扩展 Ref 06 第 05 节）
  - `0019` Agentic AI 与 MCP 服务器供应链治理（OWASP ASI04）（已发布；已扩展 Ref 06 第 06 节 · Ch 05 & Phase 2 收官）

### Phase 3：可信溯源闭环、大规模工程化与商业总装（9–12+ 个月）
- **Ch 06 溯源证明、平台扩展性与商业矩阵总装**：
  - `0020` 构建溯源与密码学证明：SLSA v1.2、in-toto 与 Sigstore 闭环（已发布；已启 Ref 07 溯源/规模化/蓝图矩阵）
  - `0021` 企业级海量资产台账、全图谱检索与 0-day 秒级应急响应架构（已发布；已扩展 Ref 07 第 03–04 节）
  - `0022` 总架构师收官实战：全场景 SCA 产品矩阵、研发配比与竞品攻防蓝图（已发布；已扩展 Ref 07 第 05–06 节 · Phase 3 收官）

### Phase 4：产品架构与工程技术设计（1 人 + AI Agent · Go+Python · 双模落地）
- **Ch 07 产品架构与工程技术设计**：
  - `0023` 全场景 SCA 产品域模型、五类角色旅程与核心闭环编排（已发布；已启 Ref 08 产品架构与双模矩阵）
  - `0024` 1 人 + AI 模块化单体架构：Go↔Python 强契约与快慢双路径任务编排（已发布；已扩展 Ref 08 第 03 节）
  - `0025` 多租户隔离（PG RLS）、Finding 稳定指纹状态机与 Outbox 多存储一致性（已发布；已扩展 Ref 08 第 04 节）
  - `0026` 一套代码双模交付：Hybrid Runner、Air-Gapped 私有化与 RBAC/开放平台底座（已发布；已扩展 Ref 08 第 05 节）
  - `0027` AI 协同质量防线：SCA 黄金样本回归评测、OTel 剖析与 Monorepo/Spec 落地（已发布；已扩展 Ref 08 第 06 节 · CH 07 & 全 27 课收官）

## Workspace Maintenance Rule
- 每次新增课程或速查卡后，同步更新根目录 `index.html` 的课程状态、链接与进度计数，并在新课顶部导航栏保持指向 `../index.html`。
- **自动部署 GitHub Pages**：每完成一课（完成课程 HTML、速查卡、`index.html` 与 `NOTES.md` 状态同步后），自动在工作区根目录执行 `git add -A && git commit -m "feat(lesson): complete lesson XXXX ..." && git push`（本仓库已配置 `gh` HTTPS 凭据助手，直接推送 `origin/main` 即可自动触发 `https://zhang3say.github.io/sca/` 更新）。
