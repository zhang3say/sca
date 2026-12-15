# 实证开源审计纠偏：CENTRIS 商业专利禁令、Ghidra BSim + PG 复用与 CycloneDX 离散门禁

在为 VeriBOM 评审立项 `V2-P01`（C/C++ 代码片段同源检测与无源码二进制逆向 SCA）期间，学习者对早期拍定的 `0.85` 置信度折扣与 `0.70` PR 阻断阈值提出质疑，并触发了面向真实开源仓库与规范的 3 路并行 `/deep-research` 实证核查。核查结果直接揭示了初版 Lesson 0016 与 Ref 06 中的三处高危工程与法务盲区，已优先完成课程订正后再反哺产品 Spec。

## Evidence

1. **专利与协议实证**：核查 `WOOSEUNGHOON/Centris-public` 官方仓库发现明文声明 *“the patent of CENTRIS is held in LABRADOR LABS, and thus commercial usage of this repository and source code is not allowed.”*；同时核实 `OSSPolice`、`B2SFinder`、`BinaryAI`、`EMBA`、`FACT_core`、`SourcererCC`、`cve-bin-tool` 均为 `GPL-3.0`，`scanoss/engine` & `ldb` 为 `GPL-2.0`（仅客户端 `scanoss.py` 为 `MIT`）。
2. **现成宽松底座实证**：核查 `NationalSecurityAgency/ghidra` 确认其官方内置 **BSim（`Apache-2.0`）** 已具备 Sleigh → P-Code → 控制流/数据流 LSH 跨架构函数检索能力，且原生支持 **PostgreSQL** 后端（需严禁启用 `SSPL` 协议的 Elasticsearch 后端）；同时本地核查 `veribom/go.mod` 中既有的 `syft v1.57.2` 与 `osv-scalibr v0.5.4`（均为 `Apache-2.0`）已覆盖 Layer A（ELF `.note.package`、PE `VERSIONINFO`、Go buildinfo、Rust `cargo-auditable`、Conan/vcpkg），仅在 stripped C/C++ 静态库（Layer B）留白。
3. **标准与门禁实证**：核查 CycloneDX 1.6/1.7 规范及 Trivy / Grype / SCANOSS / ORT / Dependency-Track / cve-bin-tool 6 大开源实现，确认**没有任何主流工具采用 `0.85` 类固定置信度乘法折扣**；且 CycloneDX 规定 `component.versionRange` **仅允许在 `isExternal: true` 时使用**，本地扫描组件（`isExternal: false`）禁止写 `component.versionRange`。

## Implications

- **专利排雷与 GPL 排雷同等重要**：后续评估学术论文落地商业闭源产品时，除核查 `LICENSE` 文件外，必须同步核查仓库声明的商业专利禁令（FTO 风险）；源码同源多仓歧义治理从复刻 CENTRIS 转向无专利争议的「Winnowing (2003) + TLSH + SCANOSS 风格物理门槛 + ORT `SnippetFinding`/`SnippetChoices` 持久化裁决」。
- **站在现成宽松底座上减少重造轮子**：Layer A 复用 `syft` / `osv-scalibr`，Layer C 采用 **Ghidra Headless + BSim + PostgreSQL**（替代从零训练 Gemini GNN），把自研火力集中在开源空白区（Layer B `.rodata` 高 IDF 字符串与魔数常量表 + Pure Go 同源引擎）。
- **拒绝拍脑袋魔数，回归客观集合语义与物理门槛**：漏洞区间匹配改用客观枚举 `range_match_kind`（`exact` | `contained` | `partial_overlap`）与离散版本重叠比 $|C \cap V| / |C|$；PR Gate 对 `partial_overlap` 默认降级为复核告警（对齐 `UNKNOWN` 许可证不误杀原则），具体数值门槛交由 M2/M3 物理参数与黄金评测集实测校准。
