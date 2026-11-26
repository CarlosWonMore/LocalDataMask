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

## 6. 未实现非目标与已知限制（均为 change 内声明过的边界）

- OpenAI Responses / Anthropic / NER / Redis / 持久化 vault / 独立 MCP 中间件：Non-Goal，未实现。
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
