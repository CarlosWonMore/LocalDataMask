# Tasks

实施约束：DSH 按组顺序执行，先写失败测试再实现；不得修改 `specs/` 来迎合实现，不得使用真实秘密、真实业务语料或 FedPII。需要改变行为、首发范围或安全边界时停止实施并回到 change 评审。每项完成后只勾选已有验证证据的任务。

## 1. Workspace 与合成测试基座

- [x] 1.1 按 design.md 创建 Rust workspace、核心 crate、proxy/cli 和 mock 目录；以 `cargo metadata --no-deps`、`cargo fmt --all -- --check` 验证结构与依赖方向可解析。
- [x] 1.2 建立版本化合成 fixtures、生成参数与人工复核记录，覆盖中文 PII、假 API Key、JSON 转义、SSE 任意切分、并行工具调用和 MCP `tools/call`；以 fixture 解析测试及敏感来源审查验证仓库不含真实数据。
- [x] 1.3 实现 mock LLM、mock 工具、mock MCP 和故障注入入口，使测试可读取上游实际请求、工具实际参数和鉴权结果；以一个不做脱敏的透明转发冒烟测试验证基座可用。
- [x] 1.4 在 change 内建立需求到测试的追踪矩阵初稿，将六个 capability 的每个 Scenario 映射到计划测试；以检查脚本或人工清单验证无空行、无未映射场景。

## 2. 脱敏核心与内存 vault

- [x] 2.1 实现核心作用域、content block、Entity、Patch、RestoreTarget 和分类错误模型；以编译期依赖测试证明 core 不包含 HTTP、OpenAI/MCP 厂商结构或第三方 SDK。
- [x] 2.2 实现固定版本 L0 身份证、手机号、银行卡、邮箱和高置信度凭据识别及近似负例；以有效/无效校验位、全半角、分隔符、订单号和时间戳测试验证确定性、P/R 统计和未命中零修改。
- [x] 2.3 实现 HMAC 值派生 token、40 bit/8 字符 Base32、请求级映射和冲突拒绝；以重复值、类型隔离、注入碰撞、不同进程重放测试验证同值同 token、映射唯一和无随机依赖。
- [x] 2.4 实现占位符保护区、幂等及普通文本跨片段回填；以 `mask(mask(x))`、`mask(rehydrate(mask(x)))`、跨三个 chunk 和未知 token 测试验证往返一致及 `vault_miss` 失败关闭。
- [x] 2.5 为核心错误与审计事件加入秘密清理；以扫描全部日志、错误和 panic 输出的测试验证 fixtures 原始秘密未出现，并补充核心行为说明与测试结果。

## 3. OpenAI Chat Completions codec 与 SSE

- [x] 3.1 实现请求解码、raw span 映射和字节级 Patch 编码；以无命中原 buffer 相等、key 顺序/空白/Unicode 保持及引号、反斜杠、换行恢复测试验证零触碰和合法 JSON。
- [x] 3.2 实现 messages、历史 assistant tool calls、tool 角色结果和工具定义分区；以协议 fixtures 验证只改允许内容，工具 Schema、工具名、调用 ID、鉴权头及缓存元数据不变。
- [x] 3.3 实现下行普通文本 SSE 有界回填；以 token 跨 chunk、未知 token、畸形片段和流结束残留测试验证不重复、不残缺、不静默放行。
- [x] 3.4 实现按 `tool_call.index + id` 隔离的参数缓冲和完整块输出；以任意切分、转义中间切断、并行交错及未知 delta 测试验证不串参数、不提前执行、opaque 内容不被改写。
- [x] 3.5 为 codec 增加协议边界说明与负对照；以关闭 JSON 转义、合并并行缓冲两个变异测试必须变红来验证测试有效。

## 4. 会话隔离与 content-block 复用

- [x] 4.1 实现可信标头配置、租户/客户端/标头类型/值复合键和 API Key HMAC 指纹；以同值跨租户、Key 轮换、伪造标头及日志扫描测试验证隔离和不落原始 Key。
- [x] 4.2 实现无标头请求级 StateScope/VaultVisibility 与稳定 TokenScope；以相同首条提示、相同模型、HTTP/2 连接复用及连续两轮测试验证无跨请求状态读取且 L0 token 保持稳定。
- [x] 4.3 实现可信压缩标头处理；以压缩后回填和伪造压缩标头测试验证只清旧前缀状态、保留当前合法 vault，未可信标头不改变状态。
- [x] 4.4 实现 content-block 带钥内容身份和 `masked_raw_bytes` 复用；以角色不同、隔离域不同、JSON 转义不同、前插字符和中间删块测试验证精确复用及变化块整体重检。
- [x] 4.5 实现完整请求发送和版本分级策略；以历史编辑、常规升级、安全修复升级及显式重扫测试验证不只发增量、旧版本可审计共存、已知漏检不得为缓存继续放行。
- [x] 4.6 为隔离和复用编写负对照；以启用连接五元组共享、改用旧 span、忽略安全修复标志三个变异测试必须变红来验证保护有效。

## 5. 凭据执行器与工具闭环

- [x] 5.1 实现进程内 CredentialRegistry、目标受众和最小权限配置；以注册/轮换、未知引用、跨租户引用和 401 清理测试验证真实秘密只在单次执行局部使用且不出现在模型文本与日志。
- [x] 5.2 实现未注册高置信度秘密阻断及传输鉴权独立注入；以用户粘贴假 Key、请求体与鉴权头同值、上游 mock 鉴权测试验证 `unregistered_credential` 和上游认证成功可同时成立。
- [x] 5.3 实现 mock ExecutionAdapter 的工具/动作/字段/目标白名单；以允许调用、非授权工具、自由文本秘密请求、伪造引用和下游 401 测试验证凭据不会被恢复进普通文本或传给错误目标。
- [x] 5.4 实现工具参数普通 PII 恢复、结构化 JSON 构造和恢复后 JSON Schema 校验；以字符串、数值、引号/换行、未知占位符和非白名单字段测试验证类型正确、参数合法及失败不执行。
- [x] 5.5 实现 mock MCP `tools/call` 与结果闭环；以控制字段断言、客户资料结果再次脱敏、下一轮同 token 和工具失败测试验证 `id/method/params.name` 不变、结果关联正确。
- [x] 5.6 为凭据和工具执行增加负对照；以跳过字段白名单、允许普通文本展开秘密、恢复后不做 Schema 校验三个变异测试必须变红来验证测试有效。

## 6. 端到端样板与数据治理

- [x] 6.1 串联“合成明文请求 → 上游仅见占位符 → 流式工具调用 → 本地正确执行 → 工具结果再脱敏 → 最终答复”非流式与 SSE 两条 E2E；以 mock 上游、工具输入和最终输出三方断言验证闭环。
- [x] 6.2 增加并行调用、映射碰撞、vault miss、未知引用、恶意自由文本、压缩、历史编辑和检测器安全升级 E2E 负例；以明确错误分类、零工具副作用和零秘密日志验证失败关闭。
- [x] 6.3 建立公开合成 CI 清单与私有金标准报告模板，记录样本单位、分布、版本、调参隔离和复核比例；以检查脚本验证公开目录不含真实派生语料且 FedPII 任务保持受阻。
- [x] 6.4 更新首发使用边界与 mock 执行器接入说明，明确无标头省算力限制、L0 缓存承诺、常规/安全升级差别及 `credential_ref` 对执行器的依赖；以按文档全新启动 mock 演示验证说明可复现。

## 7. 集成验证与交付

- [x] 7.1 运行 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 和 `cargo test --workspace`，保留完整命令、版本、退出码和汇总结果，任何失败不得勾选。（独立验收新增 6 项失败后重开；项目方 2026-11-27 独立复跑：FMT=0、CLIPPY=0、TEST=158 passed/0 failed（含三轮补测 6 条），rustc 1.100.0）
- [x] 7.2 独立重放全部 SSE fixtures 和 E2E，并扫描工作区日志、测试输出和审计事件；以原始秘密零出现、工具实际输入正确、上游请求无原始秘密为完成判据。（项目方 2026-11-27 独立重放：`cargo test --workspace` 覆盖 e2e/e2e_gap/leak_scan/mutation/data_governance；serve 联调独立复跑 `mini_upstream` + `serve` + POST：上游请求 1 次、body 仅见 `[[MASK:PHONE:MGPLEYXL]]` 等占位符、三项原值零命中、客户端回填明文成功）
- [x] 7.3 完成需求追踪矩阵和实施报告，逐项链接测试证据、列出未实现非目标与已知限制；以六个 capability 的所有 Scenario 均有通过证据或明确阻塞原因作为交付判据。
- [x] 7.4 将变更提交给项目方独立验收，不在实施侧自行 archive；以交付 commit、工作区状态、测试命令和变异负对照清单可供复核为完成判据。（2026-11-27 交付 commit `2d337e7`，工作区干净；门禁计数与变异清单见 `acceptance.md` §6 与本文件 8.x。归档结论仍由项目方出具，实施侧未 archive）

## 8. 独立验收阻塞项修复（Loomy）

- [x] 8.1 修复非流式客户端工具参数恢复与唯一执行者语义；以 `acceptance_nonstream_client_receives_executable_tool_arguments` 通过且同一调用不会被客户端和代理双重执行为完成判据。
- [x] 8.2 修复 SSE 客户端工具参数恢复、完整性与唯一执行者语义；以 `acceptance_stream_client_receives_executable_tool_arguments` 及原有并行/任意切分测试通过为完成判据。
- [x] 8.3 修复未知目标与 audience 凭据校验，不得允许 Option::None 绕过；以 `acceptance_unknown_credential_target_is_denied` 和新增 audience 不匹配测试通过为完成判据。
- [x] 8.4 将压缩代次接入实际复用失效路径且保留合法 vault；以 `acceptance_compaction_invalidates_actual_reuse_records` 及压缩后回填测试通过为完成判据。
- [x] 8.5 对缺失工具 Schema 的请求失败关闭；以 `acceptance_tool_without_schema_does_not_execute` 通过且零工具副作用为完成判据。
- [x] 8.6 在公共引擎边界清理所有上游错误响应；以 `acceptance_upstream_error_body_is_sanitized_at_engine_boundary` 通过且 HTTP/mock 两种上游均不泄露为完成判据。
- [x] 8.7 更新使用文档、实施报告和 `acceptance.md` 复验结果；以 6 项新增验收、原有 136 项测试、fmt、clippy、变异负对照及 OpenSpec strict 全部通过为完成判据。
- [x] 8.8 补「客户端执行模式 AuthSlot 只下发引用标签」回归测试（6.4 的防护此前无任何测试覆盖，`demo` 走代理模式也验证不到）；以 `executor::client_executor_mode_auth_slot_gets_ref_label_not_secret` 通过、且把 `RestoreMode::Client` 改为写 `secret_view()` 时该测试变红为完成判据。（项目方变异复验：变红 3 passed/1 failed，还原后 4 passed）
- [x] 8.9 补「恢复后参数必须通过声明 Schema」的守卫测试，并给 serve 补工具策略装载入口（`--tool-policy <file>` / `LDM_TOOL_POLICY`）：此前 serve 的 policies 为空，客户端收到的工具参数永远是占位符，真实接入无法执行；以 `executor::restored_args_must_pass_declared_schema`、`executor::policy_json_drives_client_arg_restore` 通过，外部客户端两轮闭环实测客户端拿到真值、上游零明文，非法/冲突配置 `exit 2` 为完成判据。（项目方实测：VERDICT PASS；两处变异分别命中 `executor.rs:196`、`executor.rs:300`）

## Workflow follow-up

- 项目方独立执行 OpenSpec strict 校验、全量测试、变异负对照和端到端验收。
- 对关键安全场景实施独立变异与跨会话审计，不采信实施侧自述结果。
- 验收通过后回写必要的事实状态，再评审是否 archive；archive 后复核主规格合并结果。
