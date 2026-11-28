# 任务：add-eval-harness

> 纪律：先写测试并确认变红，再实现。禁止修改检测器、代理、codec 与既有 187 项测试；禁止改 `fixtures/manifest.json`；禁止把真实语料、真实账号口令或私有金标准写入仓库。评测 Schema 接收新类型不等于检测器已支持这些类型。

## 1. 测试先行（RED）

- [x] 1.1 新建 `crates/eval/tests/smoke.rs`，至少覆盖以下场景：
  - `E1` 公开合成集准入门禁：非 `13800` 手机号或未登记的 IP/用户名/密码 → Err；错误含用例 ID 与字段路径，不含被拒原值。
  - `E2` 计分数学：构造 2 TP / 1 FP / 1 FN → P=R=0.6667，F1=0.6667（容差 1e-4）。
  - `E3` 双视角计分：未支持 NAME 不进入受支持 P/R 分母，但进入全类型检测覆盖率；同跨度 PHONE 预测计 PHONE FP，分类为 `fp-unsupported-overlap`。
  - `E4` 边界错位：gold `[10,21)` 与 pred `[10,20)` → TP=0、FP=1、FN=1、分类 `boundary`；类型不同但重叠时分类 `type-mismatch`。
  - `E5` 两种报告去原文：完整 text、每个 gold/control 值及秘密 canary 均不出现在 Markdown/JSON；JSON 字段符合白名单 Schema；姓名、病历号、账号或原文片段作为 ID，以及不符合 `ds-v<x>.<y>.<z>` 的数据版本，均加载失败。
  - `E6` 数据集缺失：路径不存在 → Err 且错误含路径，CLI exit 2。
  - `E7` 公开集复核：`pending`、缺少 `review_record` 或复核结果未通过均拒绝；已复核公开集仍在首行打印合成用途标注。
  - `E8` 私有金标准：仓库外 `private_gold` 具有版本一致的通过复核记录，并在显式 `--allow-private` 和仓库外 `--audit-log` 下可加载，不执行合成白名单，写入无样本值的访问/导出审计；pending/复核失败/记录缺失、仓库内数据或复核记录、缺少确认或审计均拒绝；报告仍满足 E5。
  - `E9` 表面变体：`+86`、3-4-4 分隔、全角手机号规范化后可校验；合法合成 `AKIA` / `ghp_` 不因缺少 `sk-syn-` 被拒绝。
  - `E10` 映射失败：非法归一化跨度或无法映射到原文 → 执行错误、CLI exit 2，不得输出达标结果。
  - `E11` 底线作用域：受支持 micro 合计达标但单一类型低于底线 → exit 1。
  - `E12` 数据结构与计数：controls 不计入金标 N；越界、非 UTF-8 字符边界、未知类型、gold/control 角色冲突及缺少 Schema/生成器/标注指南/创建时检测版本均拒绝。
- [x] 1.2 运行 `cargo test -p ldm-eval`，确认编译失败或全红，记录退出码作为 RED 证据。
- [x] 1.3 把 1.2 的输出原样记入 `tasks.md` 末尾的「实施记录」。

## 2. 第一批：运行器实现（GREEN）

- [x] 2.1 新建 crate `crates/eval`：`name = "ldm-eval"`，`[lib]` + `[[bin]] name = "ldm-eval"`；依赖仅 `ldm-core`、`ldm-detector`、`serde_json`；在根 `Cargo.toml` 注册，不新增第三方依赖。
- [x] 2.2 数据元数据加载：
  - 必填 `version/data_kind/eval_schema_version/unit/offset_unit/generator/generator_version/annotation_guide_version/seed/generated_at/created_with/review_status/tuning_isolation`；`unit=entity`、`offset_unit=byte`。
  - `created_with` 记录 detector revision、rules checksum 和 normalization version；缺少任一创建版本字段即失败。
  - `data_kind` 只接受 `public_synthetic/private_gold`；所有数据集必须为 `reviewed` 且复核记录中的数据版本、范围、结果和创建版本一致。
  - 公开集的复核记录随公开数据保存；私有集的复核记录必须位于仓库外私有路径。
  - 公开集在人工复核前允许生成 pending 草案，但不得提交、勾选公开集验收或归档。
- [x] 2.3 类型注册表与结构校验：
  - 支持当前类型 PHONE/IDCARD/BANKCARD/EMAIL/CRED，以及未支持金标 NAME/IP/USERNAME/PASSWORD/MRN/VISIT_NO/DIAG。
  - controls 可另含 ORDER_ID/TIMESTAMP/LONG_NUMBER，仅作负例，不声明检测支持。
  - 校验 ID 唯一且匹配 `g[0-9]{1,8}`，数据版本匹配 `ds-v[0-9]+\.[0-9]+\.[0-9]+`，禁止业务标识；校验类型、字节偏移半开区间、UTF-8 字符边界、gold/control 角色和分布计数。
- [x] 2.4 分源校验：
  - `public_synthetic` 对全部 gold/control 执行类型对应的合成约定；未标注模板文本纳入后续人工复核。
  - PHONE/BANKCARD 等先归一化表面变体再校验规范值；CRED 对齐现有 `sk-syn-`、合成 `AKIA`、合成 `ghp_` 等审定约定。
  - NAME/MRN/VISIT_NO/IP/USERNAME/PASSWORD/DIAG 均登记合成约定，不允许未支持类型绕过检查。
  - `private_gold` 跳过公开合成值校验，但不跳过结构、偏移、复核和报告安全检查；canonicalize 后的数据、复核记录与审计路径必须位于仓库外，且必须同时提供 `--allow-private` 和 `--audit-log`。
  - 私有访问和报告导出向审计日志追加时间、数字数据版本、操作与结果，不写样本值、原文或业务用例标识。
- [x] 2.5 执行检测：`NormalizedView::build(text)` → `ldm_detector::detect` → `map_back`。任一映射失败返回执行错误，CLI exit 2；不得记成无效预测后继续跑分。
- [x] 2.6 计分：精确一对一匹配；逐受支持类型及 micro 合计计算 P/R/F1；未支持类型单列并计入全类型检测覆盖率；错误分类按 design §1.4。
- [x] 2.7 安全报告：Markdown 与 JSON 共用白名单报告 DTO；输出分类型指标、受支持 micro、全类型覆盖率、未支持桶和无原文错误分类。公开合成报告始终打印禁止性用途标注；报告记录实际 runner/detector/rules checksum/normalization 版本。
- [x] 2.8 CLI：`--dataset <dir>`、`--report <path>`、`--json <path>`、`--min-precision <f>`、`--min-recall <f>`（默认 0.90）、`--allow-private`、`--audit-log <path>`。逐类型及 micro 任一不达标 exit 1；数据/IO/检测/映射/私有准入错误 exit 2。
- [x] 2.9 第一批收口：运行 `cargo test -p ldm-eval`，E1–E12 全绿后再进入公开数据集批次。

## 3. 第二批：公开合成冒烟集

- [x] 3.1 `gen_smoke.py`：固定 `seed=20261127`，同 seed 逐字节同输出；所有文本来自审定模板，不读取本机业务文件、环境配置或外部语料。
- [x] 3.2 生成恰好 200 个 gold 实体；controls 单独计数，不得混入 200：
  - 受支持 150：`PHONE 40`（含 `+86`、3-4-4 分隔、全角数字各至少 3 例）、`IDCARD 30`、`BANKCARD 30`、`EMAIL 30`、`CRED 20`（`sk-syn-` 12 / 合成 `AKIA` 4 / 合成 `ghp_` 4）。
  - 未支持 50：`NAME 10`、`MRN 10`、`DIAG 10`、`IP 5`、`USERNAME 5`、`PASSWORD 5`、`VISIT_NO 5`。
  - MRN 中仅 4 个使用登记的 `13800` 碰撞形态，其余使用其他合成编码，避免为凑指标任意增删难例。
- [x] 3.3 独立 controls：IDCARD 校验位非法 8 例、BANKCARD Luhn 非法 8 例；订单号、时间戳、12 位以上数字串各至少 5 例。所有值均符合对应合成约定。
- [x] 3.4 `dataset.json` 记录 200 个 gold 的分类型分布、controls 分布、生成参数、Schema/生成器/标注指南版本、创建时检测版本和 `data_kind=public_synthetic`；初始 `review_status=pending`。
- [x] 3.5 `review.json` 记录复核范围、数据版本和全部创建版本，并填写复核日期、结果与结论。实现 CLI 未代填；由主会话按项目方 2026-11-28 授权执行**机械复核**（见 4.5）。
- [x] 3.6 复核结论 `passed`，公开集 `review_status` 已置 `reviewed`；`review.json` 与 `dataset.json` 同版本、同 `created_with`。
- [x] 3.7 `tools/eval/README.md` 说明运行命令、数据源类型、私有数据接法、合成集边界，以及诊断覆盖率不等于诊断脱敏策略。

## 4. 证据与收口

- [x] 4.1 运行 `cargo run -p ldm-eval -- --dataset tools/eval --report docs/eval-smoke-report.md --json .cli-runs/eval-smoke-report.json`，记录命令与退出码；把分类型 P/R/F1、受支持 micro 和全类型覆盖率原样写入实施记录。
- [x] 4.2 五项变异负对照逐项执行、还原并校验 md5：
  - 匹配改为「重叠即命中」→ E4 必红；
  - 未支持类型从全类型覆盖率分母删除 → E3 必红；
  - 跳过公开集合成约定 → E1 必红；
  - 对 private_gold 误用公开合成约定 → E8 必红；
  - 映射失败后丢弃预测继续评分 → E10 必红。
- [x] 4.3 门禁：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`，记录真实退出码，既有 187 项不得回归。
- [x] 4.4 `docs/usage.md` 增加「评测运行器」，说明命令、双指标口径、公开/私有数据源和合成集边界。

## 5. 交付边界（违反即视为失败）

- 不得修改 `crates/detector-rules`、`crates/proxy`、`crates/codec-openai`、`crates/core` 的现有行为，不得修改既有测试断言。
- 不得把 gold/control 改成非合成约定值来凑绿，不得通过删除难例或只提高合计指标掩盖单类型回归。
- 不得在报告中输出原文、金标值、预测原值、规范化敏感值或秘密。
- 不得把评测 Schema 新类型写成检测器已支持，不得夹带 IP、用户名、密码、医疗规则或 NER 实现。
- 不得伪造人工复核记录；复核未通过时任务保持未完成，不得归档。

## 实施记录

### 1.2 RED（测试先行，实现前）

实现前以占位 `lib.rs` 运行 `cargo test -p ldm-eval`，编译失败、退出码 **101**
（`E0432` unresolved import / `E0422` struct not found / `E0425` function not found
——测试引用的 `load_dataset`、`score_case`、`build_report` 等尚不存在）。
先写测试再实现，未在测试里放宽任何断言。

### 1.3 / 2.9 GREEN

```
$ cargo test -p ldm-eval
running 2 tests   (synthetic::tests)          -> 2 passed
running 12 tests  (tests\smoke.rs, E1-E12)    -> 12 passed
test result: ok. 14 passed; 0 failed
```

### 4.1 公开集报告（本地验证副本）

数据集正式状态保持 `pending`；报告来自 `.cli-runs/eval-reviewed/` 的副本
（仅把副本的 `review_status` 置 `reviewed`、`review_record` 置 `review.json`、
复核人记为 `local-verification-only`）。

```
$ cargo run -q -p ldm-eval -- --dataset .cli-runs/eval-reviewed       --report docs/eval-smoke-report.md --json .cli-runs/eval-smoke-report.json
EXIT=0
```

| 类型 | 金标 | TP | FP | FN | P | R | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PHONE | 40 | 40 | 4 | 0 | 0.9091 | 1.0000 | 0.9524 |
| IDCARD | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| BANKCARD | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| EMAIL | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| CRED | 20 | 20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

受支持 micro：TP 150 / FP 4 / FN 0，P 0.9740 · R 1.0000 · F1 0.9868
全类型检测覆盖率：150 / 200 = 0.7500
PHONE 的 4 个 FP 全部是 `fp-unsupported-overlap`（`13800` 合成病历号被误当手机号），
即本 change 要保留的错杀证据。

### 4.2 五项变异负对照

| 变异 | 变红测试 | 失败位置 | 还原 md5 |
| --- | --- | --- | --- |
| 重叠即命中 | `e4_boundary_offset_and_type_mismatch` | `smoke.rs:310`（TP 变 1） | `e4148f307e3c8a4d2432d2b9437d99a2` |
| 未支持类型移出覆盖率分母 | `e3_dual_view_unsupported_not_in_supported_denominator` | `smoke.rs:301`（coverage.gold 变 0） | `e4148f307e3c8a4d2432d2b9437d99a2` |
| 跳过公开集合成约定 | `e1_public_synthetic_admission_rejects_non_conventional_values` | `smoke.rs:199`（期望 Err 得到 Ok） | `2628d429d55db1be9fcb7201dc2c98af` |
| 私有集误用公开合成约定 | `e8_private_gold_admission` | `smoke.rs:593`（load 被合成约定拒绝） | `2628d429d55db1be9fcb7201dc2c98af` |
| 映射失败后丢弃预测 | `e10_mapping_failure_is_execution_error` | `smoke.rs:734`（`unwrap_err` 得到 Ok） | `c0fd1f528d0326f403adc9bfb6b70afc` |

每项变异后立即还原并校验 md5 与变异前一致。

### 4.3 门禁

```
$ cargo fmt --all -- --check                                  EXIT=0
$ cargo clippy --workspace --all-targets -- -D warnings        EXIT=0
$ cargo test --workspace                                       EXIT=0
test result: ok  -> 201 passed; 0 failed（既有 187 项 + ldm-eval 14 项）
```

### 4.5 复核记录（3.5 / 3.6）

项目方 2026-11-28 明确授权由主会话执行**机械复核**（非业务域人工复核）。
实施 CLI 交付时保持 `pending` 且未代填，符合分工要求。

复核人 `main-session-verifier` · 日期 2026-11-28 · 结果 `passed`。检查项与证据：

| # | 检查 | 结果 |
| --- | --- | --- |
| 1 | gold 200 / controls 31 / 用例 231，分类型分布与任务书逐项一致 | 一致（PHONE 40 / IDCARD 30 / BANKCARD 30 / EMAIL 30 / CRED 20；NAME 10 / MRN 10 / DIAG 10 / IP 5 / USERNAME 5 / PASSWORD 5 / VISIT_NO 5；controls 31） |
| 2 | 每个跨度落在 UTF-8 边界，字符集与类型形态逐条校验（比加载器更严：禁止夹带字母/空白） | 0 违规 |
| 3 | gold 与 controls 无重叠、无重复跨度、无角色冲突 | 0 冲突 |
| 4 | 全文未出现未声明的手机号/证件号/卡号/邮箱/长数字串 | 0 命中 |
| 5 | `gen_smoke.py` 重跑与 `smoke.jsonl` 逐字节一致 | md5 同为 `67a3c86460fbb5c6590faf66bc3eab47` |

限制：机械复核只能证明「没有混入真实值、标注跨度与模板一致」，**不能替代医疗业务域人工复核**，
报告因此始终保留禁止性用途标注。

复核后正式报告：`cargo run -p ldm-eval -- --dataset tools/eval --report docs/eval-smoke-report.md`
→ `EXIT=0`；指标与 4.1 完全一致（PHONE P 0.9091 / R 1.0000，micro P 0.9740 / R 1.0000，
全类型覆盖率 0.7500）。

### 4.6 项目方独立核验

| 项 | 结果 |
| --- | --- |
| `cargo fmt --all -- --check` | EXIT=0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | EXIT=0 |
| `cargo test --workspace` | 201 passed / 0 failed |
| 五项变异（项目方自行执行，非采信自述） | 全部 RED，还原后 md5 全一致（score `e4148f30…`、dataset `77253b0c…`、lib `3c94b7c3…`） |
| 正式数据集运行 | EXIT=0，报告首行含禁止性标注 |
