# 任务：add-anthropic-input-object-keyed-rules

> 纪律：先写测试并确认变红，再实现。禁止引入第三方依赖；禁止把真实语料、真实口令或私有金标准写入仓库。
> 本 change 允许修改既有测试中的**版本号与精确占位符期望**（因 `DETECTOR_VERSION` 升级导致 token 重算），
> 但不得放宽任何断言强度：原本精确比对的，改期望值而不是改成 `starts_with`。
> 每个实现组自带它那部分工作需要的测试与文档，不集中到收尾组。

## 1. 测试先行（RED）

- [x] 1.1 `crates/detector-rules` 新增 `detect_member` 测试模块，覆盖
  （对应 masking-core「结构化成员的键名识别」与「结构化成员的对象成员值类型恢复」）：
  - `M1` 键命中：`("password", "hunter2")` → 一个 `Secret`，跨度等于整值
  - `M2` 键未命中但值有形：`("receiver_phone", "13800000001")` → `Phone`
  - `M3` 键未命中且值无形：`("note", "hello")` → 零命中
  - `M4` 归一化同源：`api_key` / `apiKey` / `API-KEY` / `api key` 四写法命中同一清单项
  - `M5` 幂等：值为合法占位符 → 零命中、输出不变
  - `M6` 数值字面量：`("password", "123456")` 且 `from_number_literal = true`
  - `M7` 凭据让渡：`("令牌", "ghp_SYNTH000000000000001")` → `Credential`，跨度不变
  - `M8` 含空格的密码 `"my pass word"` 整个被遮（不因文本形态字符集被截断）
  - `M9` `key = None` 时与 `detect()` 结果逐项相同
  - `M10` 空值与字面量：`""`、`null`、`true` → 零命中
  **验证**：`cargo test -p ldm-detector detect_member` —— 此时应全红（函数不存在 → 编译失败记为 RED 证据）。
- [x] 1.2 `crates/itest/src/anthropic.rs` 新增对象成员形态测试，覆盖
  （对应 protocol-codec「对象成员的键名上下文参与判定」「对象成员键未命名单」「对象成员块的边界与键不作为数据」）：
  - `M11` `{"password":"hunter2"}` → 上游零明文，键与其余字节不变
  - `M12` `{"note":"hunter2"}` → 逐字节原样
  - `M13` `{"13800000001":"note"}` → 键是手机号也不被改写（键不作为数据）
  - `M14` 嵌套 `{"payload":{"password":"hunter2"}}` → 命中
  - `M15` `{"password":123456}` → wire 仍是合法 JSON（`serde_json` 可解析）
  - `M16` 不合规形状 `tool_result.content` 为对象时不得成为漏检通道
  **验证**：`cargo test -p ldm-itest anthropic` —— M11/M14/M15/M16 应红，M12/M13 平凡通过（尚无规则）。
- [x] 1.3 `crates/store-memory/src/reuse.rs` 新增身份测试，覆盖
  （对应 cache-reuse「相同值位于不同成员键」）：
  - `M17` 同 kind/role/raw 但 member_key 不同 → 身份不同
  - `M18` member_key 为 `None` → 身份与 v2（不含键）一致
  - `M19` 负对照：`{"note":"x"}` 先记录后，`{"password":"x"}` 查询不得命中
  **验证**：`cargo test -p ldm-store` —— 应红（签名不含 member_key → 编译失败）。
- [x] 1.4 `crates/itest/src/e2e.rs` 新增端到端测试 `M20`：
  完整请求经 `mask_request` 后上游 body 无明文、`Masked` 审计事件不含键、不含原值。
  **验证**：`cargo test -p ldm-itest e2e` —— 应红。
- [x] 1.5 运行 `cargo test --workspace`，把退出码与首屏输出记入文末「实施记录」。
- [x] 1.6 对抗性探针：成员键是否会经审计 `location` 泄露。
  **理由**：`location` 由 codec 生成、进审计事件，若直接拼成员键，键本身是敏感值（如手机号）时就构成泄露。
  **验证**：`crates/itest/src/member_audit.rs::m21_pii_shaped_member_key_never_reaches_audit`。
  该测试在「location 拼键名」的实现下必红，改为下标后转绿（已实测 RED→GREEN 与 md5 还原）。

## 2. 块粒度：成员键贯通 codec 与 pipeline

- [x] 2.1 `crates/codec-openai/src/openai.rs`：`WireBlock` 增 `member_key: Option<&'a str>`；
  既有三处构造点（Text / ToolCallArgs / ToolResult）填 `None`。
  **验证**：`cargo build --workspace` 通过，`cargo test --workspace` 不回归（此步行为不变）。
- [x] 2.2 `crates/codec-openai/src/anthropic.rs`：`collect_input_leaves` 在遍历对象成员时把
  `Member.key` 填进块的 `member_key`；数组下标与嵌套路径不影响键的取值（取直接键）。
  **验证**：`cargo test -p ldm-codec` 通过；M11/M12 仍红（检测器尚未接入）。
- [x] 2.3 `tool_result.content` 为对象时走同一成员提取路径（防御性覆盖，见 design D5）。
  **验证**：M16 由红转绿。
- [x] 2.4 `crates/proxy/src/pipeline.rs`：把 `block.member_key` 传给检测入口与复用层两处调用。
  **验证**：`cargo build --workspace` 通过。

## 3. 检测器成员入口

- [x] 3.1 `crates/detector-rules/src/lib.rs`：新增
  `detect_member(view: &NormalizedView, key: Option<&str>, opts: &DetectOptions) -> Vec<Entity>`，
  按 design D2 的四分支实现（None 委托 / 占位符短路 / 键命中整值 / 未命中委托）。
  复用既有 `keyed_kind`、`normalize_key_label`、`classify_keyed_value`、`normalize_entity_value`，
  **不新增清单、不新增归一化实现**。
  **验证**：M1–M10 转绿；`cargo test -p ldm-detector` 全绿。
- [x] 3.2 在 `crates/detector-rules/src/lib.rs` 的模块文档补一句：成员入口与文本入口共用同一清单。
  **验证**：`cargo doc --no-deps -p ldm-detector` 无告警。

## 4. 复用身份纳入成员键

- [x] 4.1 `content_identity`、`ReuseStore::check`、`ReuseStore::record` 增加 `member_key: Option<&str>` 参数，
  以显式分隔符并入哈希输入；pipeline 两处调用透传。
  **验证**：M17–M19 转绿；`cargo test -p ldm-store` 全绿。
- [x] 4.2 负对照确认：临时把 member_key 从哈希输入移除，M17/M19 必红，还原后 md5 一致。
  **验证**：记录 md5 前后值。

## 5. 版本升级与涟漪

- [x] 5.1 `DETECTOR_VERSION: 2 -> 3`；`SECURITY_FIX_RELEASES` 增加 `3`；`rules_checksum()` 加入成员形态描述。
  **验证**：`cargo test -p ldm-detector` 通过；`assert_eq!(DETECTOR_VERSION, 3)` 断言更新。
- [x] 5.2 逐条更新因 token 重算受影响的精确占位符期望（改期望值，不降强度）。
  **验证**：`git diff` 逐条核对，禁止整文件重写；`cargo test --workspace` 全绿。
- [x] 5.3 `e2e::e5_v1_record_rebuilt_under_routine` 补 v2→v3 一段（v2 记录在 Routine 下同样 Blocked）。
  **验证**：该测试通过，且新增断言在注释掉的 `crosses_security_fix` 下会红。
- [x] 5.4 `docs/usage.md` 补：对象成员形态现被覆盖；流式路径不覆盖；v3 重扫语义。
  **验证**：文档 diff 与 `docs/implementation-report.md` §4.5 的「已知限制」段落一致（该段落需同步改写为「已修复」）。

## 6. 收口

- [x] 6.1 变异负对照（逐项改、逐项还原、md5 校验，禁止批量还原）：
  - `V1` `detect_member` 忽略 key（直接委托 `detect`）→ M1 必红
  - `V2` 去掉占位符短路 → M5 必红
  - `V3` `content_identity` 去掉 member_key → M17/M19 必红
  - `V4` `collect_input_leaves` 不填 member_key → M11 必红
  - `V5` 成员值走 `scan_text_value` 的字符集约束 → M8 必红
  **验证**：五项逐一变红，还原后 md5 与变异前一致。
- [x] 6.2 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
  `cargo test --workspace` 全绿，记录测试总数。
- [x] 6.3 `openspec validate add-anthropic-input-object-keyed-rules --strict` 通过。


### 实施记录

**RED 证据（写实现前）**

`cargo test --workspace`：

```
error[E0425]: cannot find function `detect_member` in this scope        (×2)
error[E0061]: this function takes 5 arguments but 6 supplied           (×3, content_identity)
error[E0061]: this method takes 8 arguments but 9 supplied             (×2, check/record)
```

编译期即红，符合「新入口尚不存在」的预期。anthropic 侧在独立运行的 RED 中：
`2 passed; 5 failed`——m12/m13 平凡通过（尚无规则时不改写），m11/m14/m15/m16 红。

**GREEN 证据（最小实现后）**

| 阶段 | 命令 | 结果 |
| --- | --- | --- |
| 检测器成员入口 | `cargo test -p ldm-detector` | 34 passed / 0 failed |
| 复用身份 | `cargo test -p ldm-store` | 32 passed / 0 failed |
| Anthropic 端到端 | `cargo test -p ldm-itest --lib anthropic::m` | 7 passed / 0 failed |
| 全量 | `cargo test --workspace` | **246 passed / 0 failed** |

**版本升级涟漪（逐项核对，未整文件重写）**

- `e2e::e5_v1_record_rebuilt_under_routine`：断言 `DETECTOR_VERSION == 2` → `3`；
  回退点 `bump_detector_revision(2)` → `(3)`；新增 v2→v3 一段（独立会话域，避免与
  前面的 v1/v3 记录在同一个复用域互相覆盖）。
- `e2e::security_fix_upgrade_blocks_stale_hits`：升级模拟 `bump(3)` → `bump(4)`
  （当前版本已是 3，3 不再构成「升级」）。
- `reuse::routine_upgrade_keeps_old_hit_unless_crossing_security_fix`：非安全修复的对照组
  由 v2→v3 改为 **v3→v4**（3 现已是安全修复版本，原对照组语义失效）。
- 精确占位符断言：无硬编码 d1 命名空间，token 重算未波及；`cargo test` 直接绿。

**变异负对照（五项，逐项改、逐项还原、md5 校验）**

| 编号 | 变异 | 变红的测试 | md5 |
| --- | --- | --- | --- |
| V1 | `detect_member` 忽略 key | `member::m1/m4/m6/m8` | `68b8592d…` 一致 |
| V2 | 去掉占位符短路 | `member::m5` | `68b8592d…` 一致 |
| V3 | `content_identity` 去 member_key | `identity_distinguishes_member_key`、`member_key_blocks_cross_key_reuse` | `a2c966e6…` 一致 |
| V4 | `collect_input_leaves` 不填 member_key | `anthropic::m11`、`m14` | `ead1b982…` 一致 |
| V5 | 成员值走文本字符集约束 | `member::m8` | `68b8592d…` 一致 |

**与任务文本的偏差（需说明）**

1. **M6（数值字面量）改写**：任务原文要求 `detect_member` 对 `("password","123456")` 自行置
   `from_number_literal`。实现中发现检测器只拿到孤立值文本，无从判断它是否来自 JSON 数字节点——
   臆测会让字符串成员里的 `"123456"` 也被当数值恢复。改为与 `detect()` 同口径：标记由调用方
   按块类型（`NumberKind`）给出，检测器不猜。测试改为锁定「检测器不得臆测」。
2. **V3 与 V4 首次运行未红**：变异脚本的 `cargo test` 过滤串写错（`-p ldm-store a b` 形式不匹配
   测试名），实际未跑任何用例。改用 `--lib -- <名>` 后两项均正常变红，已重跑并记录。

**门禁（收口）**

```
cargo fmt --all -- --check                      → FMT_OK
cargo clippy --workspace --all-targets -D warnings → Finished（0 告警）
cargo test --workspace                          → passed=246 failed=0
cargo run -p ldm-eval -- --dataset tools/eval    → EVAL_EXIT=0，结果：通过
openspec validate <change> --strict             → valid
```

**收口阶段发现并修复的缺陷（对抗性复核）**

探针实测：`location` 由 `collect_input_leaves` 的路径拼接生成，原实现拼的是成员键，
于是一个**键本身是手机号**的成员把号码原样写进了审计：

```
AUDIT action=CacheMiss location=Some("messages[0].content[0].input.13800000001")
```

这直接违反本 change 新增的规格（键 MUST NOT 出现在审计事件中），且是审计契约
「定位别名仅含下标、不含内容」的既有要求。修复：路径段改用下标（`input[0]`），
键仍作为 `member_key` 随块传递（检测需要），但不进任何字符串别名。

超出任务清单的这一步记为 1.6，并补了对应规格段落（protocol-codec「对象成员块的边界与
键不作为数据」增列审计定位要求）与回归测试 `member_audit::m21`。

**遗留**

- Anthropic SSE 流式路径未覆盖（proposal 已列非目标）：参数是 `partial_json` 增量，
  键名上下文在拼接完成前不可判定。若日后要覆盖，需在 `input_json_delta` 累积完成后
  按完整对象重新走成员路径，而不是逐帧判定。



（由实施方追加：RED 证据、每个阶段的测试计数、变异结果、遗留问题）

## Workflow follow-up

（归档阶段执行，不计入本 change 的勾选进度）

- 归档后重新抽取场景：`python tools/extract_scenarios.py` → `python tools/gen_traceability.py`
- 在 `tools/gen_traceability.py` 的 `M` 映射里补本 change 新增的场景行（否则 `matrix_check` 会红）
- 归档后全量复跑 `cargo test --workspace`，确认 `openspec validate --specs` 7/7 通过
- 回滚须知：revert 后必须 `admin_rescan` 清域，否则会复用 v3 结果（见 design Migration Plan）
