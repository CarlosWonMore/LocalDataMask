# 需求 → 测试追踪矩阵生成器
# 读取 docs/scenarios.json，应用人工映射，输出 docs/traceability.md。
# 映射不完整（缺条目/空测试列）时退出码非零 —— 对应任务 1.4 的"无空行、无未映射场景"。
import io, json, os, sys
sys.stdout.reconfigure(encoding='utf-8')

M = {
 # ---- cache-reuse ----
 ("cache-reuse", "相同文本位于不同角色"): ("ldm-store reuse::identity_differs_by_role_kind_domain_and_bytes", "通过"),
 ("cache-reuse", "相同内容位于不同隔离域"): ("ldm-store reuse::no_cross_domain_reads", "通过"),
 ("cache-reuse", "未变化的历史块"): ("ldm-itest e2e::content_block_exact_hit_skips_redetect", "通过"),
 ("cache-reuse", "原始 JSON 使用不同转义"): ("ldm-store reuse::same_decoded_text_different_escape_bytes_are_distinct", "通过"),
 ("cache-reuse", "历史块前部插入文本"): ("ldm-itest e2e::prefix_inserted_block_must_redetect; ldm-itest mutation::mutation_reusing_old_spans_corrupts_prefixed_text", "通过"),
 ("cache-reuse", "客户端删除中间历史块"): ("ldm-itest e2e_gap::deleted_middle_block_keeps_untouched_later_blocks_reused", "通过"),
 ("cache-reuse", "历史中间发生编辑"): ("ldm-itest e2e::full_request_always_sent_not_delta; e2e_gap::deleted_middle_block...", "通过"),
 ("cache-reuse", "常规模型版本升级"): ("ldm-store reuse::routine_upgrade_keeps_old_hit_unless_crossing_security_fix", "通过"),
 ("cache-reuse", "安全修复升级"): ("ldm-itest e2e::security_fix_upgrade_blocks_stale_hits; mutation::mutation_ignoring_security_flag_serves_stale_cache", "通过"),
 ("cache-reuse", "管理员显式重扫"): ("ldm-itest e2e_gap::admin_rescan_invalidates_cache_with_events; ldm-store reuse::explicit_invalidate_reports_affected_block_count", "通过"),
 ("cache-reuse", "无标头连续请求"): ("ldm-store reuse::request_visibility_is_ephemeral_per_uuid; ldm-itest e2e::no_header_requests_share_no_state", "通过"),
 # ---- credential-execution ----
 ("credential-execution", "代理转发需要上游 API Key"): ("ldm-itest e2e::registered_credential...(鉴权头注入) auth_header_channel_independent_of_body_detection", "通过"),
 ("credential-execution", "请求体包含与鉴权头相同的文本"): ("ldm-itest e2e::auth_header_channel_independent_of_body_detection", "通过"),
 ("credential-execution", "工具需要已配置凭据"): ("ldm-itest e2e::registered_credential_text_to_ref_and_executor_resolves", "通过"),
 ("credential-execution", "未注册秘密出现在模型绑定文本"): ("ldm-itest e2e::unregistered_credential_blocks_request; ldm-store engine::unregistered_credential_blocked", "通过"),
 ("credential-execution", "凭据发生轮换"): ("ldm-proxy credentials::rotation_keeps_ref_but_changes_secret; ldm-store engine::registered_credential_becomes_stable_ref", "通过"),
 ("credential-execution", "允许的工具使用允许的引用"): ("ldm-proxy credentials::allowed_path_succeeds_and_otherwise_denied", "通过"),
 ("credential-execution", "工具或字段不在白名单"): ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied; mutation::mutation_skipping_field_whitelist_expands_unauthorized_fields", "通过"),
 ("credential-execution", "模型伪造未知引用"): ("ldm-proxy credentials::unknown_ref_denied; ldm-itest e2e::unauthorized_tool...(ghost.tool 拒绝)", "通过"),
 ("credential-execution", "模型要求在答复中显示 API Key"): ("ldm-itest e2e_gap::ref_token_in_model_text_shows_label_never_secret; mutation::mutation_allowing_text_secret_expansion_leaks_key", "通过"),
 ("credential-execution", "恶意工具请求额外秘密字段"): ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied (note=Forbidden)", "通过"),
 ("credential-execution", "MCP 客户端令牌用于第三方 API"): ("ldm-proxy credentials::audience_mismatch_denies_transitive_forward", "通过"),
 ("credential-execution", "下游返回认证失败"): ("ldm-itest e2e_gap::downstream_401_is_sanitized_and_no_retry; ldm-mock-tools::unauthorized_failure_safe", "通过"),
 # ---- evaluation-data ----
 ("evaluation-data", "新增公开合成样本"): ("ldm-fixtures::provenance_ledger_matches_detector; manifest_files_all_parseable (generator/seed/review 字段)", "通过"),
 ("evaluation-data", "真实文档经过可逆脱敏"): ("ldm-fixtures::provenance 约定谓词（检出即须登记；可逆脱敏语料无法命中合成约定即红）; docs 模板第 2 节", "通过"),
 ("evaluation-data", "标注人员处理真实语料"): ("docs/evaluation-gold-standard-template.md 私有存储/访问审计字段; ldm-itest data_governance::gold_standard_template_contains_required_governance_fields", "通过(治理声明)"),
 ("evaluation-data", "发布评测结果"): ("模板第 3 节发布格式(仅聚合字段); data_governance 模板断言", "通过(治理声明)"),
 ("evaluation-data", "尚未评估 FedPII"): ("ldm-fixtures::fedpii_blocked_marker; ldm-itest data_governance::fedpii_blocked_until_written_review", "通过"),
 ("evaluation-data", "第三方数据审查未通过"): ("同 27 闸门(仓库无第三方数据引用即通过, 引入即阻断)", "通过"),
 ("evaluation-data", "建立首发业务金标准"): ("模板第 1 节字段(样本单位/实体计数/分布/复核比例); data_governance 模板断言", "通过(治理声明)"),
 ("evaluation-data", "强格式项验收"): ("ldm-detector::id_card_valid/id_card_invalid_checksum_rejected/phone_variants/bank_card/bank_card_spaced/email_basic (每类正例+无效校验位+近似负例)", "通过"),
 ("evaluation-data", "合成集取得满分"): ("模板分离声明(合成满分≠业务); ldm-fixtures 仅 CI 定位", "通过(治理声明)"),
 ("evaluation-data", "评估 L3 中文能力"): ("模板第 3 节 L3 评估口径; 首发 Non-Goal(无 NER/L3) —— 规格落地为治理约束而非本 release 测试", "N/A-首发范围"),
 ("evaluation-data", "修改规则以修复漏检"): ("模板调参隔离字段; ldm-itest e2e::security_fix_upgrade(版本链) + ldm-fixtures versions 记录", "通过(治理声明)"),
 # ---- masking-core ----
 ("masking-core", "相同输入重复脱敏"): ("ldm-store vault::deterministic_same_value_same_token; ldm-itest e2e::no_header_requests_share_no_state(逐字节)", "通过"),
 ("masking-core", "配置版本不同"): ("ldm-store reuse::routine_upgrade_keeps_old_hit_unless_crossing_security_fix; ldm-itest mutation::mutation_ignoring_security_flag", "通过"),
 ("masking-core", "已脱敏文本再次进入内核"): ("ldm-store engine::mask_is_idempotent_over_output; ldm-core placeholder::scan_multiple_adjacent(保护区)", "通过"),
 ("masking-core", "占位符与普通敏感值相邻"): ("ldm-itest e2e_gap::adjacent_placeholder_zone_kept_while_new_secret_masked", "通过"),
 ("masking-core", "同值同类型重复出现"): ("ldm-store vault::deterministic + vault_bind_idempotent(单映射)", "通过"),
 ("masking-core", "后缀碰撞"): ("ldm-store vault::vault_bind_idempotent_and_collision_rejects", "通过"),
 ("masking-core", "不同类型包含相同文本"): ("ldm-store vault::type_isolation_same_text", "通过"),
 ("masking-core", "普通文本完整往返"): ("ldm-store engine::mask_then_rehydrate_roundtrip; ldm-itest e2e::e2e_downstream_rehydrates_plain_pii", "通过"),
 ("masking-core", "占位符跨越两个片段"): ("ldm-store engine::streaming_reassembles_byte_split_token / streaming_three_chunk_split; ldm-itest e2e::cross_chunk_placeholder_rehydrated_once", "通过"),
 ("masking-core", "vault 中不存在 token"): ("ldm-store engine::unknown_token_vault_miss; ldm-itest leak_scan::every_error_variant_text_is_secret_free", "通过"),
 ("masking-core", "回填中途发生错误"): ("ldm-store engine::plain_text_between_tokens_and_miss_atomicity", "通过"),
 ("masking-core", "无实体命中"): ("ldm-codec json_span::no_patch_preserves_buffer_exactly; ldm-itest e2e_gap::no_entity_hit_returns_byte_identical_request", "通过"),
 ("masking-core", "发生脱敏或回填错误"): ("ldm-store engine::errors_and_debug_outputs_never_leak_secrets; ldm-itest leak_scan::audit_events_and_errors_never_contain_secrets + panics_do_not_leak_secrets", "通过"),
 # ---- session-isolation ----
 ("session-isolation", "无标头请求连续执行两轮"): ("ldm-itest e2e::no_header_requests_share_no_state(两轮独立+token 稳定)", "通过"),
 ("session-isolation", "当前请求需要回填"): ("ldm-itest e2e::e2e_downstream_rehydrates_plain_pii(当轮回填)", "通过"),
 ("session-isolation", "相同标头值来自不同租户"): ("ldm-store sessions::same_header_value_different_tenants_isolated; ldm-itest e2e::trusted_header_key_isolates_tenants", "通过"),
 ("session-isolation", "同一客户端更换 API Key"): ("ldm-store sessions::rotated_key_fingerprint_new_isolation_domain; ldm-itest e2e::rotated_client_key_changes_fingerprint_domain", "通过"),
 ("session-isolation", "两个会话具有相同首条提示和模型"): ("ldm-itest e2e::headerless_first_prompt_collision_has_isolated_vaults (R2-Q2 回归)", "通过"),
 ("session-isolation", "两个请求复用同一连接"): ("结构保证：StateScope 键不含连接/UA/IP 维度(open_request 签名仅 headers+uuid)；行为同 51 的无标头隔离; ldm-itest e2e::no_header_requests_share_no_state", "通过(结构性)"),
 ("session-isolation", "会话状态存在但当前内容不匹配"): ("ldm-itest e2e::prefix_inserted_block_must_redetect(加载状态后独立校验内容身份)", "通过"),
 ("session-isolation", "哈希校验通过但 vault 目标不受信任"): ("ldm-store reuse::no_cross_domain_reads; ldm-itest mutation::mutation_connection_or_content_sharing_leaks_across_requests(危险镜像)", "通过"),
 ("session-isolation", "收到压缩后首个主请求"): ("ldm-itest e2e_gap(见 trusted_compaction) e2e::trusted_compaction_keeps_vault_but_bumps_generation", "通过"),
 ("session-isolation", "标头来源不受信任或未启用"): ("ldm-itest e2e::untrusted_compaction_header_does_not_change_state; ldm-store sessions::untrusted_header_falls_back_to_none", "通过"),
 ("session-isolation", "Hook 与代理共享本地信任域"): ("首发无 Hook 形态(Non-Goal)。类型层已预留：core::scope 导出 TokenScope/VaultVisibility 供未来形态对齐；跨形态传递测试另开 change", "阻塞-非首发范围"),
 ("session-isolation", "Hook 与代理作用域不兼容"): ("同 57。兜底语义已测：未知占位符一律 vault_miss 失败关闭(ldm-store engine::unknown_token_vault_miss)", "阻塞-非首发范围"),
 # ---- tool-calling ----
 ("tool-calling", "OpenAI 工具调用"): ("ldm-itest e2e::registered_credential.../mock_mcp...(id/name/结构保留断言); e2e_gap::downstream_401(assistant tool_calls id 保留于第二轮)", "通过"),
 ("tool-calling", "MCP 工具调用"): ("ldm-mock-mcp::handles_tools_call_preserves_control_fields; ldm-itest e2e::mock_mcp_tools_call_control_fields_untouched", "通过"),
 ("tool-calling", "普通工具定义随请求发送"): ("ldm-itest e2e_gap::tool_definitions_are_byte_preserved_and_credential_gate_blocks", "通过"),
 ("tool-calling", "工具定义包含真实 API Key"): ("同上(含 sk-syn Key 的 tools → config_safety_error)", "通过"),
 ("tool-calling", "占位符被拆到多个 chunk"): ("ldm-store engine::streaming_three_chunk_split; ldm-itest e2e::cross_chunk_placeholder_rehydrated_once; downstream_parallel(Every(6) 任意切)", "通过"),
 ("tool-calling", "并行工具调用交错到达"): ("ldm-itest e2e::downstream_parallel_tool_calls_isolated_and_complete; mutation::mutation_merging_parallel_buffers_corrupts_arguments", "通过"),
 ("tool-calling", "JSON 在字符串或转义中间切断"): ("ldm-itest e2e::downstream_parallel(Every(6) 切断转义) + codec::surrogate_pair/escape_roundtrip", "通过"),
 ("tool-calling", "手机号字段需要真实值"): ("ldm-itest e2e::registered_credential...(执行器收到真实号码); e2e::number_literal...", "通过"),
 ("tool-calling", "数值类型字段包含占位符"): ("ldm-itest e2e::number_literal_argument_restored_as_number", "通过"),
 ("tool-calling", "非白名单自由文本包含秘密占位符"): ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied; mutation::mutation_skipping_field_whitelist", "通过"),
 ("tool-calling", "原值包含引号或换行"): ("ldm-codec json_span::escape_roundtrip_quotes_backslash; mutation::mutation_disabling_json_escape_breaks_wire", "通过"),
 ("tool-calling", "签名与思考块经过代理"): ("ldm-itest e2e_gap::opaque_and_unknown_stream_fields_pass_through_byte_identical", "通过"),
 ("tool-calling", "工具返回客户资料"): ("ldm-itest e2e::mock_mcp_tools_call_control_fields_untouched(结果再脱敏断言)", "通过"),
 ("tool-calling", "下一轮模型引用工具结果中的占位符"): ("同上(re_tok contains phone: 跨轮同 token)", "通过"),
 ("tool-calling", "并行调用中一项校验失败"): ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied(拒绝项不执行、其余轮次继续、不伪装成功)", "通过"),
 # ---- credential-execution ----
 ("credential-execution", "装载标签后鉴权槽可用"): ("ldm-itest executor::label_only_credential_restores_auth_slot", "通过"),
 ("credential-execution", "配置包含秘密字段被拒绝"): ("ldm-proxy credential_file::rejects_secret_field; credential_file::rejects_duplicate_label", "通过"),
 ("credential-execution", "仅标签凭据被要求提供秘密"): ("ldm-proxy credentials::label_only_cannot_yield_secret", "通过"),
 ("credential-execution", "标签权限不匹配时失败关闭"): ("ldm-itest executor::label_only_credential_restores_auth_slot(跨租户反向守卫)", "通过"),
 ("credential-execution", "未声明目标服务的鉴权槽被拒绝"): ("ldm-itest executor::auth_slot_without_target_service_is_denied; ldm-proxy policy::tests::rejects_auth_field_without_target_service", "通过"),
 ("credential-execution", "目标服务与凭据目标不一致时失败关闭"): ("ldm-itest executor::auth_slot_target_service_mismatch_is_denied", "通过"),
 ("credential-execution", "受众与目标服务不一致时失败关闭"): ("ldm-itest executor::auth_slot_audience_mismatch_is_denied", "通过"),
 ("credential-execution", "两条恢复路径判定一致"): ("ldm-itest executor::auth_slot_audience_mismatch_is_denied(同源执行器断言); ldm-proxy credentials::allowed_path_succeeds_and_otherwise_denied", "通过"),

 # ---- protocol-codec ----
 ("protocol-codec", "OpenAI 请求走 OpenAI 路径"): ("ldm-itest 全量 OpenAI 回归(185 项); ldm-codec protocol::tests::p1_dispatch_matches_openai_request_blocks", "通过"),
 ("protocol-codec", "Anthropic 请求走 Anthropic 路径"): ("ldm-itest anthropic::a1_system_text_masked; ldm-codec protocol::tests::p2_anthropic_rejects_openai_shape", "通过"),
 ("protocol-codec", "未知路径被拒绝"): ("ldm-proxy route::protocol_for_path(未知路径 None -> 404); 真实进程 POST /v1/unknown = 404 unknown_endpoint", "通过"),
 ("protocol-codec", "系统提示中的手机号被脱敏"): ("ldm-itest anthropic::a1_system_text_masked", "通过"),
 ("protocol-codec", "工具参数对象中的敏感值被脱敏"): ("ldm-itest anthropic::a2_tool_use_input_string_and_number_leaves_masked", "通过"),
 ("protocol-codec", "工具定义包含凭据被阻断"): ("ldm-itest anthropic::a4_tool_schema_credential_blocks", "通过"),
 ("protocol-codec", "工具调用参数回填为可执行值"): ("ldm-itest anthropic::a5_response_text_and_input_restored; anthropic::a5_response_fixture_restores_input_leaves", "通过"),
 ("protocol-codec", "鉴权槽只下发引用标签"): ("ldm-itest anthropic::a6_auth_slot_mismatch_keeps_placeholder", "通过"),
 ("protocol-codec", "必填字段缺失按协议拒绝"): ("ldm-itest anthropic::a7_missing_max_tokens_rejected", "通过"),
 ("protocol-codec", "文本跨帧回填"): ("ldm-itest anthropic::s1_anthropic_text_delta_restores_split_placeholder", "通过"),
 ("protocol-codec", "并行工具调用不串参数"): ("ldm-itest anthropic::s2_two_tool_calls_accumulate_independently_in_index_order", "通过"),
 ("tool-calling", "助手消息只带工具调用"): ("ldm-itest e2e::assistant_tool_args_without_content_field_is_masked", "通过"),
 ("tool-calling", "工具执行后的历史被再次上送"): ("ldm-itest e2e::assistant_tool_args_masking_is_idempotent; 真实 CodeBuddy 端到端 tool_loop_test.py plain=[]", "通过"),
 ("tool-calling", "带 content 的助手消息行为不变"): ("ldm-itest 全量回归 187 passed（既有请求脱敏用例输入均带 content）", "通过"),

 # ---- evaluation-data ----
 ("evaluation-data", "运行公开冒烟集"): ("cargo run -p ldm-eval -- --dataset tools/eval EXIT=0；docs/eval-smoke-report.md", "通过"),
 ("evaluation-data", "边界相差一个字节"): ("ldm-eval tests/smoke.rs::e4_boundary_offset_and_type_mismatch", "通过"),
 ("evaluation-data", "归一化跨度映射失败"): ("ldm-eval tests/smoke.rs::e10_mapping_failure_is_execution_error；lib.rs 返回 EvalError::Mapping", "通过"),
 ("evaluation-data", "金标包含姓名"): ("ldm-eval tests/smoke.rs::e3_dual_view_unsupported_not_in_supported_denominator", "通过"),
 ("evaluation-data", "院内编号被当成手机号"): ("ldm-eval tests/smoke.rs::e3；正式报告 g161–g164 fp-unsupported-overlap(MRN)", "通过"),
 ("evaluation-data", "临床术语进入评测集"): ("smoke.jsonl DIAG 10 条仅计全类型覆盖率；报告未支持桶单列，不推断脱敏策略", "通过"),
 ("evaluation-data", "公开集尚未复核"): ("ldm-eval tests/smoke.rs::e7_public_review_gate_and_banner", "通过"),
 ("evaluation-data", "加载私有金标准"): ("ldm-eval tests/smoke.rs::e8_private_gold_admission", "通过"),
 ("evaluation-data", "私有金标准缺少复核"): ("ldm-eval tests/smoke.rs::e8_private_gold_admission", "通过"),
 ("evaluation-data", "私有声明试图绕过仓库准入"): ("ldm-eval tests/smoke.rs::e8_private_gold_admission（仓库内路径/缺 --allow-private/缺审计均拒绝）", "通过"),
 ("evaluation-data", "合成报告用途标注"): ("ldm-eval tests/smoke.rs::e7；docs/eval-smoke-report.md 首行含禁止性标注", "通过"),
 ("evaluation-data", "合成值违反约定"): ("ldm-eval tests/smoke.rs::e1_public_synthetic_admission_rejects_non_conventional_values", "通过"),
 ("evaluation-data", "合成手机号包含表面变体"): ("ldm-eval tests/smoke.rs::e9_surface_variants_and_alternative_credential_forms；synthetic::tests", "通过"),
 ("evaluation-data", "合成凭据采用其他审定形态"): ("ldm-eval tests/smoke.rs::e9（AKIA / ghp_）", "通过"),
 ("evaluation-data", "缺少版本证据"): ("ldm-eval tests/smoke.rs::e12_structure_validation_and_gold_count", "通过"),
 ("evaluation-data", "用例 ID 或版本携带敏感信息"): ("ldm-eval tests/smoke.rs::e5_reports_carry_no_sample_text_or_values", "通过"),
 ("evaluation-data", "生成两种格式报告"): ("ldm-eval tests/smoke.rs::e5（Markdown 与 JSON 双格式去原文）", "通过"),
 ("evaluation-data", "合计达标但单一类型回归"): ("ldm-eval tests/smoke.rs::e11_gate_scope_single_type_below_threshold_exits_1", "通过"),

 ("protocol-codec", "参数完整后下发可执行帧"): ("ldm-itest anthropic::s3_synth_partial_json_parses_to_restored_executable_args; anthropic::s5_message_delta_and_stop_come_after_all_synth_frames", "通过"),

 # ---- add-keyed-context-rules（2026-11-29，键名上下文规则新增 16 场景） ----
 ("masking-core", "结构化键值"): ("ldm-detector keyed::k1_structured_string; ldm-itest e2e::e1_openai_history_tool_args_secret_masked", "通过"),
 ("masking-core", "结构化数字值"): ("ldm-detector keyed::k2_structured_number; ldm-itest e2e::e2_anthropic_serialized_args_secret_masked", "通过"),
 ("masking-core", "中文黏连形态"): ("ldm-detector keyed::k5_zh_adjacent", "通过"),
 ("masking-core", "空值与无信息字面量"): ("ldm-detector keyed::k10_empty_and_literals", "通过"),
 ("masking-core", "标签出现在标识符中间"): ("ldm-detector keyed::k6_negative_cases", "通过"),
 ("masking-core", "文本回填请求秘密"): ("ldm-proxy tools::s2_sealed_placeholder_is_denied_for_any_deny_secrets_setting", "通过"),
 ("masking-core", "工具参数携带秘密占位符"): ("ldm-itest e2e::e3_client_restore_rejects_secret", "通过"),
 ("masking-core", "快照与审计不含秘密"): ("ldm-store sealed::s3_snapshot_entries_carry_empty_raw_for_sealed; ldm-itest e2e::e1_openai_history_tool_args_secret_masked(审计断言)", "通过"),
 ("masking-core", "病历号形似手机号"): ("ldm-detector keyed::k7_mrn_beats_phone", "通过"),
 # 值形态让渡（实施期裁定，2026-11-30 补入主规格）：容器定跨度，值整体是凭据形态时让类型
 ("masking-core", "容器内的值整体是凭据形态"): ("ldm-detector keyed::k13_credential_form_wins_typing_inside_container", "通过"),
 ("masking-core", "已脱敏文本再次进入"): ("ldm-detector keyed::k9_placeholder_protected", "通过"),
 ("masking-core", "院内编号在工具参数中需要真实值"): ("ldm-itest e2e::mrn_restored_with_pii_policy", "通过"),
 ("masking-core", "院内编号字段未声明策略"): ("ldm-itest e2e::mrn_undeclared_field_rejected", "通过"),
 ("masking-core", "从无键名规则的版本升级"): ("ldm-itest e2e::e5_v1_record_rebuilt_under_routine; ldm-store reuse::routine_upgrade_keeps_old_hit_unless_crossing_security_fix", "通过"),
 ("tool-calling", "工具默认值含明文密码"): ("ldm-itest e2e::e4_tool_definition_secret_blocked", "通过"),
 ("tool-calling", "工具 Schema 只声明字段名"): ("ldm-itest e2e_gap::tool_definitions_are_byte_preserved_and_credential_gate_blocks; e2e::e4_tool_definition_secret_blocked(schema-only 不阻断)", "通过"),
 ("tool-calling", "工具定义含高置信度凭据"): ("ldm-itest e2e_gap::tool_definitions_are_byte_preserved_and_credential_gate_blocks", "通过"),
 # ---- add-anthropic-input-object-keyed-rules（2026-12-01，对象成员形态 10 场景） ----
 ("cache-reuse", "相同值位于不同成员键"): ("ldm-store reuse::identity_distinguishes_member_key; reuse::member_key_blocks_cross_key_reuse", "通过"),
 ("masking-core", "已知边界的对象成员命中键名"): ("ldm-detector member::m1_key_hit_masks_whole_value", "通过"),
 ("masking-core", "已知边界的成员键未命中但有值形态"): ("ldm-detector member::m2_key_miss_but_value_has_form", "通过"),
 ("masking-core", "键名清单与文本形态同源"): ("ldm-detector member::m4_normalization_shared_with_text_form", "通过"),
 ("masking-core", "对象成员的数值密码"): ("ldm-detector member::m6_number_value_masked_caller_marks_literal; ldm-itest anthropic::m15_number_member_stays_valid_json", "通过"),
 ("protocol-codec", "对象成员的键名上下文参与判定"): ("ldm-itest anthropic::m11_input_object_member_key_masks_value; e2e::m20_input_object_member_masked_end_to_end", "通过"),
 ("protocol-codec", "对象成员键未命名单"): ("ldm-itest anthropic::m12_input_object_member_key_not_in_list_untouched", "通过"),
 ("protocol-codec", "键本身形似敏感值不被遮蔽"): ("ldm-itest anthropic::m13_input_object_key_is_not_data", "通过"),
 ("protocol-codec", "敏感形态的成员键不进审计"): ("ldm-itest member_audit::m21_pii_shaped_member_key_never_reaches_audit", "通过"),
 ("protocol-codec", "键名命中但值为空"): ("ldm-detector member::m10_empty_and_literals_produce_nothing", "通过"),
}

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAMP = lambda *p: os.path.join(REPO, *p)
scenarios = json.load(io.open(STAMP('docs', 'scenarios.json'), encoding='utf-8'))
missing = [i for i, o in enumerate(scenarios)
           if (o['capability'], o['scenario']) not in M]
if missing:
    print('缺少映射:', missing); sys.exit(1)

rows = []
for i, o in enumerate(scenarios):
    tests, status = M[(o['capability'], o['scenario'])]
    assert tests.strip(), f'空测试列 {i}'
    rows.append(f"| {o['capability']} | {o['requirement']} | {o['scenario']} | `{tests}` | {status} |")

header = """# 需求 → 测试追踪矩阵（主规格 openspec/specs）

> 生成方式：`python tools/gen_traceability.py`（Scenario 由 `openspec/specs/*/spec.md` 机械抽取到 `docs/scenarios.json`）。
> 校验：`ldm-itest::matrix_check` 测试会在每次 `cargo test --workspace` 中核对
> 本矩阵行与 spec.md 场景一一对应、无空行、无未映射。
> 状态含义：通过=已有通过证据；通过(结构性/治理声明)=由类型设计或治理文档+文档校验测试承载；
> 阻塞-非首发范围=首发 Non-Goal，另开 change 时必须有测试后才能改为通过。

| Capability | Requirement | Scenario | 测试 | 状态 |
| --- | --- | --- | --- | --- |
"""
out = header + "\n".join(rows) + "\n"
summary = {}
for o in scenarios:
    st = M[(o['capability'], o['scenario'])][1]
    summary[st] = summary.get(st, 0) + 1
out += "\n## 汇总\n\n"
for k, v in summary.items():
    out += f"- {k}: {v}\n"
out += f"- 总计: {len(scenarios)}\n"

with io.open(STAMP('docs', 'traceability.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(out)
print('written docs/traceability.md rows =', len(rows))
