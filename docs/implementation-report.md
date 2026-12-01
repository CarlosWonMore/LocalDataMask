# 实施报告 — establish-core-privacy-contracts

> 实施日期：2026-11-26 · 实施人：Loomy（代 DSH 执行，按 tasks.md 分组推进）
> 本 change 未归档；验收由项目方独立执行（见文末待办）。

## 1. 环境与工具链（实测版本）

| 项 | 值 |
| --- | --- |
| OS | Windows_NT 10.0.26200 (win32) |
| rustc | 1.100.0 (0ef1bc386 2026-11-09) |
| cargo | 1.100.0 (3acc79c0c 2026-11-05) |
| clippy / rustfmt | 随 stable-x86_64-pc-windows-msvc 组件 |
| 工具链位置 | `D:\DevelopEnvironment\Rust`（RUSTUP_HOME/CARGO_HOME 全在 D 盘，不落系统盘；环境注入脚本 `rt.ps1`） |
| crates 源 | rsproxy 稀疏镜像（`.cargo/config.toml`，本机网络实测可用） |
| openspec CLI | 实测可用；`openspec validate establish-core-privacy-contracts --json` → `valid:true, issues:[]` |

## 2. 三大关卡证据（本会话实际执行命令与退出码）

```text
cargo fmt --all -- --check                    FMT=0
cargo clippy --workspace --all-targets -- -D warnings   CLIPPY=0
cargo test --workspace                        TEST_EXIT=0   总计 136 项通过、0 失败
```

> 8.x 修复后复跑（本节数字为最新）：`FMT=0`、`CLIPPY=0`、`cargo test --workspace` → **151 passed, 0 failed**。
> 其中 `cargo test -p ldm-itest acceptance_` → 6 passed, 0 failed（即验收开出的 6 项全部转绿）。
> `openspec validate establish-core-privacy-contracts --strict --json` → passed=1, failed=0。

分 crate 计数：ldm-core 12+2（含零依赖审计）、ldm-detector 11、ldm-store 30、ldm-codec 8、
ldm-proxy 10、ldm-fixtures 3、ldm-itest 46、mock-llm 8、mock-tools 2、mock-mcp 3。

## 3. 交付结构（依赖方向 = design.md §1，编译期审计测试强制）

```
crates/core            ldm-core     零第三方依赖；域模型/作用域/错误/审计/归一化/占位符/端口(ports)
crates/detector-rules  ldm-detector L0 规则 v1（校验和 FNV）+ 国际/国内手机号同 token
crates/store-memory    ldm-store    HMAC-SHA256 token、Vault/VaultManager、SessionStore、ReuseStore、SecretSentinel
crates/codec-openai    ldm-codec    span 保持式 JSON（转义映射）、OpenAI 块提取、SSE 装配
crates/proxy           ldm-proxy    Engine 编排：mask_request+复用、ClientText/ToolField 恢复、
                                    StreamTransformer(SSE 状态机)、prepare_structured(白名单+schema+authslot)、
                                    chat 多轮闭环、Credentials registry、http(std serve/转发)
crates/cli             ldm-cli      mask / roundtrip / demo（in-process 闭环演示）
crates/itest           ldm-itest    e2e(26)、leak_scan(4+1)、mutation(8)、data_governance(3)、matrix_check(2) 等共 46+
mocks/*  | tools/fixtures            纯数据 mock（只依赖 core 端口）+ fixtures 账本审查
fixtures/                            合成语料 + manifest.json（generator/seed/review/conventions/negative）
docs/traceability.md                 74 Scenario → 132 行内测试引用（本文件被 matrix_check 双向校验）
```

## 4. 关键验收结果摘要

- **上游零明文**：`leak_scan::upstream_bodies_across_full_matrix_free_of_secrets` 对 5 组场景逐轮扫描上游 body 与头（鉴权通道除外），fixtures 秘密零出现；审计事件/错误 Display/Debug/panic 捕获输出同样零命中。
- **会话隔离（R2-Q2 回归核心）**：`headerless_first_prompt_collision_has_isolated_vaults` 复现并验证“首条 user+model 撞键不串台”：相同明文、同客户端、不同 request uuid → vault 隔离、token 稳定（同值同 token）、回填各自正确。
- **复用正确性**：精确内容身份命中才复用 `masked_raw_bytes`（角色/隔离域/转义/偏移差异全部失效重检）；安全修复升级强制 Blocked+重扫；管理员 rescan 有事件与影响块数；每轮完整请求发送。
- **SSE/工具**：单字节粒度分片重组、token 跨 chunk 只回填一次、EOF 残留失败关闭（vault_miss）；并行调用按 `index+id` 隔离、参数完整前不执行不透传残片；恢复后 JSON Schema 再校验；类型恢复（number literal）通过。
- **凭据边界**：未注册高置信度秘密→`unregistered_credential` 阻断（含审计）；已注册→REF（标签对派生，轮换不漂移，e2e 验证执行时取得轮转前/后新值且模型文本永不见真值）；普通文本 deny；audience/target 校验拒绝跨服务透传；401 清理且不重试。
- **字节保持**：工具定义整段逐字节不变（fixtures 实测）；无命中请求原 buffer 逐字节相等；追加消息仅动插入点。
- **serve 联调**：`localdatamask-proxy serve` + python mini 上游 + POST 实测——上游仅见 `[[MASK:PHONE:BC77ZUSF]]`，客户端收到回填明文（见 docs/usage.md §2）。
- **口径更正（验收 §4.7）**：`chat` 闭环里的 mock 执行器成功 **不等于** 真实 Agent 工具调用可用。
  真实可用性取决于：① 客户端是否为唯一执行者并正确消费下发参数；② 执行器是否实现 `credential_ref` 解析。
  本 release 只证明协议语义与安全边界，不证明任何第三方 Agent/工具链的兼容性。

## 4.1 独立验收阻塞项修复（tasks 8.1–8.7）

项目方独立验收（`acceptance.md`）开出 6 项失败后，按 tasks 8.x 逐项修复。
**未修改任何验收测试的断言，未放宽任何规格，未改变安全边界。**

| 项 | 根因 | 修复 | 证据 |
| --- | --- | --- | --- |
| A1/A2 | 只恢复内部执行副本，客户端出口仍是 masked 参数；且代理与客户端都可能执行同一调用 | 引入 `ToolExecutor`（默认 `Client`）作为唯一执行者裁决；非流式与 SSE 出口按同一 `ClientArgsRestorer` 恢复参数 | `acceptance_nonstream_*`、`acceptance_stream_*`、`executor::client_executor_mode_never_executes_locally` |
| A3 | `target_service=None` 时跳过目标比较；`audience` 字段从未参与判定 | 目标必填（`unknown-target`），目标与 `audience` 双重校验 | `credentials::unknown_exec_target_is_denied`、`credentials::audience_field_participates_in_decision`、`acceptance_unknown_credential_target_is_denied` |
| A4 | 压缩只递增 `prefix_generation`，复用记录未绑定代次 | 记录携带 `prefix_generation`；`check` 代次不符即重检；`note_compaction` 实际调用 `invalidate_stale_generations` 移除旧记录（vault 保留） | `acceptance_compaction_invalidates_actual_reuse_records`、`e2e::trusted_compaction_keeps_vault_but_bumps_generation` |
| A5 | 缺 Schema 时只检查“是对象”就执行 | 代理执行分支缺 Schema 即 `invalid_tool_json` 失败关闭 | `acceptance_tool_without_schema_does_not_execute`、`executor::proxy_executor_requires_declared_schema_fail_closed` |
| A6 | Status 分支原样转发上游错误体 | `Engine::sanitize_upstream_error` 在公共引擎边界清理（原值换回占位符 + 残余再脱敏，失败折叠为 `upstream_error`） | `acceptance_upstream_error_body_is_sanitized_at_engine_boundary`、`mutation::mutation_unscrubbed_upstream_error_leaks_echoed_secret` |

**修复过程中发现并修正的新缺陷（未在验收清单内）**：客户端出口最初把 `AuthSlot` 展开为真实秘密，
使凭据经客户端参数外泄。已引入 `RestoreMode::{Executor, Client}`：客户端出口只下发 `cred/...`
引用标签，真实秘密仅在执行器出口的局部副本中出现。

**更正（项目方 2026-11-27 复核）**：`demo` 走代理执行模式，客户端实际收到 `[[MASK:...]]` 占位符，
不能用它验证 `cred/` 标签（原文「`demo` 实测客户端参数为 `cred/demo/crm`」不成立）。
该行为改由 `ldm-itest executor::client_executor_mode_auth_slot_gets_ref_label_not_secret` 覆盖，
并经项目方变异验证：把 `RestoreMode::Client` 改为写 `secret_view()` → 测试变红（3 passed / 1 failed），
还原后复绿。

**唯一执行者的默认值选择**：默认 `Client`。理由是代理执行需要可信 Schema 与受控执行器配置，
默认开启会让未声明 Schema 的现有接入直接失败；默认客户端执行则代理不产生任何本地副作用，
符合“不得双执行”的验收要求。既有代理执行用例已显式改为 `with_proxy_execution()` 并声明 Schema。

### 4.2 serve 工具策略装载入口（2026-11-27，项目方联调后补）

**缺口**：`proxy.rs` 的 `policies` 为空，`ClientArgsRestorer` 对所有字段走 `Forbidden`，
恢复一律失败 → `tools.rs:263` 静默保留占位符。外部客户端实测拿到 `[[MASK:PHONE:...]]`，
业务调用必然失败。测试未发现的原因：`Harness::seed_policies()` 让所有 Engine 测试都在
“已有策略”前提下运行，serve 装配层没有等价覆盖。

**修复**：新增 `policy::parse_policy`（纯函数、失败关闭）+ serve 的 `--tool-policy <file>` /
`LDM_TOOL_POLICY` 装载入口；未配置时打印明确警告，非法配置 `exit 2`。
新增 `executor::policy_json_drives_client_arg_restore`，`parse_policy` 恒返回空表时该测试
在 `executor.rs:300` 变红。

**边界**：`AuthSlot` 在 serve 下仍失败关闭（未装载凭据注册表），凭据装载留给下一 change。

### 4.3 鉴权槽受众校验的真实路径缺口（2026-11-27，独立复核发现）

**缺口**：鉴权槽存在两套判定。`ExecutionAdapter::resolve_secret` 做了目标必填、目标一致、受众一致
三条校验；但客户端聊天恢复的真实路径 `restore_walk` 只做了 `if let Some(target)` 的目标比较，
`target_service` 缺失时整段跳过，且**从未比较 `cred.audience`**。规格 L92 要求“目标服务或受众
不匹配时恢复失败”，因此这是实现未对齐规格。

**为什么既有测试没抓到**：`acceptance_unknown_credential_target_is_denied` 与
`mutation_missing_target_skips_audience_check_leaks_secret` 都调用 `resolve_secret`，
覆盖的是参考适配器；`restore_walk` 分支此前只有正向用例，没有否定用例。

**影响**：当前 serve 只下发标签，缺口不泄露秘密，但会错误下发不该授权的引用标签；
执行器出口一旦启用，同一缺口会直接注入真值，属跨受众透传。

**修复**：抽出 `credentials::authorize_auth_slot`（租户 → 工具 → 字段 → 目标必填 → 目标一致
→ 受众一致），`resolve_secret` 与 `restore_walk` 共用；`parse_policy` 在配置期拒绝
“含 `auth` 字段但缺少 `target_service`” 的工具，启动即 `exit 2`。

**证据**：`executor::auth_slot_without_target_service_is_denied`（红→绿）、
`auth_slot_audience_mismatch_is_denied`（红→绿，同一用例内含执行器路径的同源断言）、
`auth_slot_target_service_mismatch_is_denied`（回归保护 + 隔离目标比较）、
`policy::tests::rejects_auth_field_without_target_service`（红→绿）。
三项变异（目标必填改跳过、删受众比较、删配置期校验）均实测变红并还原。
真实 serve 进程：含 `auth` 无 `target_service` 的策略 → `exit 2`；三值一致配置两轮闭环 →
客户端拿到 `cred/local/crm` 与恢复后的手机号，上游零明文。

**验证边界（如实记录）**：serve 不持有秘密，“受众不符 → 拒绝”在进程外无法观测——
模型只能回显标签，拒绝与放行得到的字符串相同。该分支由引擎级测试与变异负对照覆盖，
进程级只验证正向放行与配置期失败关闭。

### 4.4 Anthropic Messages codec（2026-11-27，阶段 1–3）

**缺口**：serve 只认 `/v1/chat/completions`，Claude Code、CodeBuddy CLI 走 `/v1/messages`，
接不进来。C（opencode）已确认是客户端侧阻塞，未证明 Anthropic 路径可用。

**设计**：

- 协议挂在 `RequestCtx.protocol`，`chat` / `mask_request` 签名不变（避免改 97 个调用点）；
  `process_response_json` 保留原签名并固定 OpenAI，既有测试零改动。
- 分派层 `ldm_codec::protocol` 用枚举 `match`，OpenAI 分支逐条转调现有实现，不复制逻辑。
- 工具参数载体分两类：OpenAI 的 `function.arguments` 是字符串，Anthropic 的
  `tool_use.input` 是对象。对象回填走「Value 判定 + 叶子 span 补丁」，键序与未触碰字节不变；
  数值叶子按原类型恢复（`node.span` 整段替换）。
- SSE 必须扣住事件才能保证序列合法：工具块的 start/delta/stop 与 `message_delta`/`message_stop`
  全部暂存，`finish()` 按 `[残留文本] → [每个调用 start+delta+stop，index 升序] → [尾帧]` 输出。

**证据**：

| 阶段 | 门禁 | 说明 |
| --- | --- | --- |
| 1 分派 | 169 passed | P1/P2；合成帧搬移前后逐字节一致 |
| 2 非流式 | 179 passed | A1–A8、P3；真实进程 10 项断言全过 |
| 3 流式 | 185 passed | S1–S6；真实进程 10 项断言全过 |

真实进程流式样本（外部 HTTP 客户端）：

```text
client text: 已准备 13800000001
types: message_start, content_block_start, 3×content_block_delta, content_block_stop,
       content_block_start, content_block_delta, content_block_stop, message_delta, message_stop
args: {"headers":{"authorization":"cred/local/crm"},"receiver_phone":"13800000001"}
upstream: 两轮零明文
```

变异负对照（逐项还原并校验 md5）：

| 摘除 | 变红 |
| --- | --- |
| 对象叶子只处理顶层（嵌套不递归） | `anthropic::a2_...` @ `anthropic.rs:86` |
| Anthropic 参数全局单缓冲（忽略 index） | `anthropic::s2_...` @ `anthropic.rs:489` |
| 受众比较 | `anthropic::a6_...` @ `anthropic.rs:263` |
| `max_tokens` 必填 | `anthropic::a7_...` @ `anthropic.rs:292` |

**已知限制**：代理执行分支（`extract_schemas`、工具结果回填）仍只认 OpenAI 形状；
serve 默认客户端执行，不触发该路径。OpenAI Responses / Gemini / Bedrock 未支持。

### 4.5 键名上下文规则与 sealed 登记（2026-11-29，add-keyed-context-rules）

**为什么用键名容器**。密码、令牌、病历号的值形态任意，越随机越不可识别，
唯一稳定信号是上下文标签。v2 检测器把规则分两层且顺序固定：先按标签找「标签→值」
的完整容器跨度（结构化 `"key": "value"|number` + 文本 `label=value|label: value|中文黏连`），
整值遮蔽、标签与分隔符原样保留；形态规则只在容器之外运行。容器优先是安全判据：
`病历号13800900000` 若先跑手机号规则会得到错误的类型与错误的跨度，此前的 4 个
PHONE 假阳性（评测 g161–g164）正源于此。标签归一化（去 `` `_` `-` `.` `` 空格、转小写）
使 `api_key`/`apiKey`/`API-KEY`/`api key` 同命中；英文标签必须带分隔符、中文标签允许
黏连，值字符集 `[A-Za-z0-9_-]`（有分隔符时追加 `.@`）且 ≥4 长，`true/false/null` 显式排除。
清单随 `DETECTOR_VERSION = 2` 固定，不可运行时关闭——「关掉规则即绕过安全承诺」不是可配置项。

**sealed 设计**。「不恢复」不能只靠调用方记得传 `deny_secrets`。`Secret` 实体在 vault
登记为 `sealed = true`：`raw` 为空、`normalized` 是带域分隔的
`HMAC(INFO_SEALED_ENTRY, tag‖0x1f‖value)` 32 字节摘要。同值同摘要使唯一性与碰撞检测
语义不变，但数据结构上就不存在原值。所有恢复入口（`TextRestore`、`ClientArgsRestorer`、
`RehydrateResolver`、快照导出）遇 sealed 返回
`CredentialPolicyDenied { reason: "keyed-secret-sealed" }` 而不是空串——空串会把下游秘密字段
静默清空、掩盖配置错误。`MRN`/`VISIT_NO` 归 `Pii`：病历号是业务必需标识，不可恢复会让
大量医疗工具不可用；按字段策略（`--tool-policy` 声明 `pii`）恢复，未声明即整次调用拒绝。

**版本升级影响**。`DETECTOR_VERSION 1→2` 使 `TokenScope.policy_namespace` 变为
`l0-d2-n1-p1`，全部占位符 token 重算（既有测试的精确期望值逐项更新）。v2 已在
`SECURITY_FIX_RELEASES` 中：复用资格判定本批补上「跨安全修复版本的记录即使
`UpgradeMode::Routine` 也 Blocked」——v1 对密码完全无感知，其脱敏输出仍含原文，
任何复用都是把漏检结果继续发给上游。评测集金标类型随之改名 `PASSWORD → SECRET`
（`syn-pw-` 前缀约定不变，text 与偏移逐字节未动，`created_with` 保持 v1）。

**实施中的两处裁定（2026-11-30 派发方已裁定，两者均获认可）**：

1. **值形态让渡**：容器命中决定跨度与语义来源，但当值本身**整体**匹配高置信度凭据形态
   （sk-/ghp_/AKIA/JWT/PEM）时类型让给 CRED——`仓库令牌ghp_...` 的评测金标是 CRED
   （g147–g150），严格容器优先会使其变成 sealed SECRET 并打穿评测底线
   （CRED 召回 0.8、SECRET 精度 0.556）。凭据形态给出的类型更具体、跨度相同，
   与「容器修正错误类型与跨度」的设计本意一致（design §2.1）。
   裁定后已补入主规格：`openspec/specs/masking-core/spec.md` 的「键名容器优先于值形态规则」
   增列类型裁定顺序与「容器内的值整体是凭据形态」场景，`keyed::k13` 为其证据。
2. **覆盖率目标修正**：受支持 8 类金标合计 170/200，覆盖率上限 0.85；变更文档写的
   0.925（185/200）系推算错误（漏算 15 个不可检出金标）。实测 0.85、底线全部通过。

**已知限制（已于 add-anthropic-input-object-keyed-rules 修复）**：原实现把 `tool_use.input`
逐叶子成块，叶子检测文本只含值不含键，因此 `{"password":"hunter2"}` 这种对象成员形态
在上游请求里原样外发——同一份数据换个载体就漏，是安全缺口而非便利性问题。

修复见 §4.6：块粒度升到「对象成员」，成员键作为上下文随块传递；`DETECTOR_VERSION 2 → 3`
且 3 计入 `SECURITY_FIX_RELEASES`，v2 记录跨版本强制重扫。

**仍存在的边界**：Anthropic SSE 流式路径未覆盖——工具参数是 `partial_json` 增量，
键名上下文在拼接完成前不可判定（见该 change 的 proposal 非目标）。

## 4.6 对象成员形态补全（add-anthropic-input-object-keyed-rules）

**缺陷本体**：Anthropic `/v1/messages` 的 `tool_use.input` 是 JSON 对象，`collect_input_leaves`
把它逐叶子成块，每块的检测文本只有值、没有键。键名规则需要「标签 + 值」共处一段文本，
因此 `{"password":"hunter2"}` 在上游请求里**原样外发**。探针实测（改前）：

```
请求：{"type":"tool_use","input":{"password":"hunter2","account":"a"}}
上游：{"type":"tool_use","input":{"password":"hunter2","account":"a"}}   ← LEAKED = true
```

**为什么不能靠改检测器解决**：叶子块里根本没有键这个字节，任何文本层规则都无从下手。
必须改**块粒度**——这是本 change 的全部工作所在。

**三个关键决策**

1. **键随块传递，不拼进检测文本**。拼文本要重新构造字符串、再把合成坐标映射回原始 buffer，
   凭空多一层换算；成员边界本来已知（`Member.value.span`），没有必要再猜。
2. **复用身份必须含成员键**。否则 `{"password":"x","note":"x"}` 中 `note` 先登记，
   `password` 随后直接命中复用、拿到未脱敏的 `x`——规则被复用机制绕过。这是安全缺陷。
3. **`tool_result.content` 为对象属不合规形状，但按防御性覆盖处理**。原实现对非 Str/Array 的
   `content` 走 `_ => {}` 静默丢弃，一个不合规客户端形状就成了完整漏检通道。

**版本升级**：`DETECTOR_VERSION 2 → 3`，3 计入 `SECURITY_FIX_RELEASES`。v2 记录对对象成员形态
完全无感知，其 masked 字节仍含明文，跨版本必须重扫。`e2e::e5` 已延伸到 v2→v3 一段。

**未覆盖**：Anthropic SSE 流式路径。工具参数是 `partial_json` 增量，键名上下文在拼接完成前
不可判定，本次只覆盖非流式的完整对象（见该 change proposal 非目标）。

**变异负对照**（五项逐一变红、逐一还原、md5 校验一致）

| 编号 | 变异 | 实测红点 |
| --- | --- | --- |
| V1 | `detect_member` 忽略 key，直接委托 `detect` | `member::m1/m4/m6/m8` 四测红 |
| V2 | 去掉占位符短路 | `member::m5` 红（幂等被破坏） |
| V3 | `content_identity` 去掉 member_key | `identity_distinguishes_member_key`、`member_key_blocks_cross_key_reuse` 红 |
| V4 | `collect_input_leaves` 不填 member_key | `anthropic::m11`、`m14` 红 |
| V5 | 成员值走文本形态字符集约束 | `member::m8` 红（含空格密码被截断） |
## 5. 变异负对照清单（任务 3.5/4.6/5.6，全部实测“必红”）

| 摘除的保护 | 变异测试 | 复现的危险 |
| --- | --- | --- |
| JSON 字符串转义 | mutation_disabling_json_escape_breaks_wire | 上游 wire 非法 JSON |
| 并行按调用隔离缓冲 | mutation_merging_parallel_buffers_corrupts_arguments | 参数互相污染 |
| 请求级 vault 隔离 | mutation_connection_or_content_sharing_leaks_across_requests | 跨请求串台取回原值 |
| 内容身份哈希（vs 旧偏移） | mutation_reusing_old_spans_corrupts_prefixed_text | 明文整体躲过遮罩 |
| 安全修复标志 | mutation_ignoring_security_flag_serves_stale_cache | 已知漏检旧结果放行 |
| 字段白名单 | mutation_skipping_field_whitelist_expands_unauthorized_fields | 非授权字段展开真值 |
| 文本禁秘密（deny_secrets） | mutation_allowing_text_secret_expansion_leaks_key | 秘密进入客户端文本 |
| 恢复后 Schema 校验 | mutation_skipping_schema_validation_passes_bad_types | 类型非法参数到达执行器 |

### 5.1 8.x 修复新增的负对照（本轮实测，逐条摘除保护后必红）

| 摘除的保护 | 变异点 | 变红的测试 |
| --- | --- | --- |
| 目标必填 | `ctx.target_service` 回退为 `Some("crm")` | `credentials::tests::unknown_exec_target_is_denied` |
| audience 参与判定 | `if target != c.audience` 恒假 | `credentials::tests::audience_field_participates_in_decision` |
| 复用查询绑定代次（真正的安全判据，`reuse.rs:140`） | 代次比较恒不成立 | `acceptance_compaction_invalidates_actual_reuse_records`（项目方实测红） |
| ~~压缩实际失效~~（口径更正 2026-11-27） | 不调用 `invalidate_stale_generations` | **无测试变红**：它是内存清理，不是安全判据；复用已被代次比较阻断。原表把它列为安全负对照，表述不准 |
| 缺 Schema 失败关闭 | 缺 Schema 时用空 object schema 兜底 | `executor::proxy_executor_requires_declared_schema_fail_closed` |
| 非流式客户端恢复 | `client_restore` 置 None | `acceptance_nonstream_client_receives_executable_tool_arguments` |
| SSE 客户端恢复 | `with_client_restore(..., None)` | `acceptance_stream_client_receives_executable_tool_arguments` |
| 上游错误体清理 | 直接透传 `err_body` | `acceptance_upstream_error_body_is_sanitized_at_engine_boundary` |

### 5.1 后续修复：历史工具调用参数未脱敏（2026-11-27，P0）

真实 CodeBuddy 接入联调时发现的。客户端执行模式把工具参数恢复成真值下发，客户端执行后
把调用历史回传，而代理没再脱敏 —— 真值原样发往上游。

**根因**：`codec-openai/src/openai.rs` 的 `request_blocks` 开头

```rust
let Some(content) = msg.get("content") else {
    continue;          // 消息没有 content 字段 → 整条跳过
};
```

处理 `tool_calls[].function.arguments` 的代码在同一循环、位于这句之后，逻辑本身正确，
`BlockKind::ToolCallArgs` 也早就定义了。但只要 assistant 消息不带 `content` 字段
（OpenAI 协议里工具调用消息的常见形态），整段失效。`anthropic.rs` 有同构写法，一并修复。

**为什么既有 185 项测试没抓到**：所有夹具的 assistant 消息都带 `content` 字段，
正好绕开了这个分支。真实客户端不带。

**三个形态的实测对照**（同一段 `arguments`，只改 `content`）：

| assistant 消息 | 上游是否见到明文 |
| --- | --- |
| `{"role":"assistant","tool_calls":[...]}` | 是（修复前），否（修复后） |
| `{"role":"assistant","content":null,"tool_calls":[...]}` | 否 |
| `{"role":"assistant","content":"...","tool_calls":[...]}` | 否 |

**修复**：`let ... else { continue }` → `if let Some(content)`，使 `content` 与 `tool_calls`
各自独立处理。两份文件各只改这一处加一个闭合花括号。

**核验**：187 passed；两项变异（恢复 continue、摘除 ToolCallArgs 登记）均变红于
`e2e.rs:151`/`e2e.rs:201` 并 md5 还原；真实 CodeBuddy 端到端 `plain=[]`，
`masks` 由 2 增至 3（多出的一项正是历史 tool_call 参数）。

## 6. 未实现非目标与已知限制（均为 change 内声明过的边界）

- OpenAI Responses / Gemini / Bedrock / NER / Redis / 持久化 vault / 独立 MCP 中间件：Non-Goal，未实现。
- **Hook 与代理跨接入形态**（session-isolation 末条 2 个场景）：首发无 Hook 形态 → 矩阵标 `阻塞-非首发范围`；兜底语义（未知占位符一律 vault_miss 失败关闭）已测。
- serve HTTP 层为本机验收形态（单线程、收集式流转发、无 TLS）；生产异步网关另行立项。
- SSE 模式下工具事件与后续轮次答复的时序说明见 docs/usage.md §1。
- 检测器 L0 精度承诺以合成集为准；中文真实业务能力须私有金标准验收（模板已交付，数据未建）。
- 合成凭据约定：`sk-syn-` 前缀 Key 若出现在 **tools 定义**中同样按配置安全错误阻断（宁严勿松）。

## 7. 待办（项目方，任务 7.4 与 Workflow follow-up）

1. 初始化/导入版本库并产出交付 commit（本次工作区无 VCS，按规范不代替项目方提交）。
2. 独立复跑：`openspec validate --strict`、三大关卡、变异负对照、E2E serve 联调。
3. 关键安全场景抽测（跨会话审计、金标准未建前的合成集回归）。
4. 验收通过后再评审是否 `openspec archive`（实施侧未归档）。

## 8. 数据与记录位置

- 追踪矩阵：`docs/traceability.md`（生成 `tools/gen_traceability.py`，校验 `ldm-itest::matrix_check`）
- 场景清单缓存：`docs/scenarios.json`
- fixtures：`fixtures/manifest.json` + `fixtures/requests/*.json`（全部命中合成约定）
- 治理模板：`docs/evaluation-gold-standard-template.md`
- 使用说明：`docs/usage.md`
- 环境脚本：`rt.ps1`；辅助验证脚本：`tools/mini_upstream.py`、`tools/calc_vectors.py`
