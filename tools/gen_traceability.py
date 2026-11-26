# 需求 → 测试追踪矩阵生成器
# 读取 docs/scenarios.json，应用人工映射，输出 docs/traceability.md。
# 映射不完整（缺条目/空测试列）时退出码非零 —— 对应任务 1.4 的"无空行、无未映射场景"。
import io, json, sys
sys.stdout.reconfigure(encoding='utf-8')

M = {
 # ---- cache-reuse ----
 0:  ("ldm-store reuse::identity_differs_by_role_kind_domain_and_bytes", "通过"),
 1:  ("ldm-store reuse::no_cross_domain_reads", "通过"),
 2:  ("ldm-itest e2e::content_block_exact_hit_skips_redetect", "通过"),
 3:  ("ldm-store reuse::same_decoded_text_different_escape_bytes_are_distinct", "通过"),
 4:  ("ldm-itest e2e::prefix_inserted_block_must_redetect; ldm-itest mutation::mutation_reusing_old_spans_corrupts_prefixed_text", "通过"),
 5:  ("ldm-itest e2e_gap::deleted_middle_block_keeps_untouched_later_blocks_reused", "通过"),
 6:  ("ldm-itest e2e::full_request_always_sent_not_delta; e2e_gap::deleted_middle_block...", "通过"),
 7:  ("ldm-store reuse::routine_upgrade_keeps_old_hit_security_fix_blocks", "通过"),
 8:  ("ldm-itest e2e::security_fix_upgrade_blocks_stale_hits; mutation::mutation_ignoring_security_flag_serves_stale_cache", "通过"),
 9:  ("ldm-itest e2e_gap::admin_rescan_invalidates_cache_with_events; ldm-store reuse::explicit_invalidate_reports_affected_block_count", "通过"),
 10: ("ldm-store reuse::request_visibility_is_ephemeral_per_uuid; ldm-itest e2e::no_header_requests_share_no_state", "通过"),
 # ---- credential-execution ----
 11: ("ldm-itest e2e::registered_credential...(鉴权头注入) auth_header_channel_independent_of_body_detection", "通过"),
 12: ("ldm-itest e2e::auth_header_channel_independent_of_body_detection", "通过"),
 13: ("ldm-itest e2e::registered_credential_text_to_ref_and_executor_resolves", "通过"),
 14: ("ldm-itest e2e::unregistered_credential_blocks_request; ldm-store engine::unregistered_credential_blocked", "通过"),
 15: ("ldm-proxy credentials::rotation_keeps_ref_but_changes_secret; ldm-store engine::registered_credential_becomes_stable_ref", "通过"),
 16: ("ldm-proxy credentials::allowed_path_succeeds_and_otherwise_denied", "通过"),
 17: ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied; mutation::mutation_skipping_field_whitelist_expands_unauthorized_fields", "通过"),
 18: ("ldm-proxy credentials::unknown_ref_denied; ldm-itest e2e::unauthorized_tool...(ghost.tool 拒绝)", "通过"),
 19: ("ldm-itest e2e_gap::ref_token_in_model_text_shows_label_never_secret; mutation::mutation_allowing_text_secret_expansion_leaks_key", "通过"),
 20: ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied (note=Forbidden)", "通过"),
 21: ("ldm-proxy credentials::audience_mismatch_denies_transitive_forward", "通过"),
 22: ("ldm-itest e2e_gap::downstream_401_is_sanitized_and_no_retry; ldm-mock-tools::unauthorized_failure_safe", "通过"),
 # ---- evaluation-data ----
 23: ("ldm-fixtures::provenance_ledger_matches_detector; manifest_files_all_parseable (generator/seed/review 字段)", "通过"),
 24: ("ldm-fixtures::provenance 约定谓词（检出即须登记；可逆脱敏语料无法命中合成约定即红）; docs 模板第 2 节", "通过"),
 25: ("docs/evaluation-gold-standard-template.md 私有存储/访问审计字段; ldm-itest data_governance::gold_standard_template_contains_required_governance_fields", "通过(治理声明)"),
 26: ("模板第 3 节发布格式(仅聚合字段); data_governance 模板断言", "通过(治理声明)"),
 27: ("ldm-fixtures::fedpii_blocked_marker; ldm-itest data_governance::fedpii_blocked_until_written_review", "通过"),
 28: ("同 27 闸门(仓库无第三方数据引用即通过, 引入即阻断)", "通过"),
 29: ("模板第 1 节字段(样本单位/实体计数/分布/复核比例); data_governance 模板断言", "通过(治理声明)"),
 30: ("ldm-detector::id_card_valid/id_card_invalid_checksum_rejected/phone_variants/bank_card/bank_card_spaced/email_basic (每类正例+无效校验位+近似负例)", "通过"),
 31: ("模板分离声明(合成满分≠业务); ldm-fixtures 仅 CI 定位", "通过(治理声明)"),
 32: ("模板第 3 节 L3 评估口径; 首发 Non-Goal(无 NER/L3) —— 规格落地为治理约束而非本 release 测试", "N/A-首发范围"),
 33: ("模板调参隔离字段; ldm-itest e2e::security_fix_upgrade(版本链) + ldm-fixtures versions 记录", "通过(治理声明)"),
 # ---- masking-core ----
 34: ("ldm-store vault::deterministic_same_value_same_token; ldm-itest e2e::no_header_requests_share_no_state(逐字节)", "通过"),
 35: ("ldm-store reuse::routine_upgrade_keeps_old_hit_security_fix_blocks; ldm-itest mutation::mutation_ignoring_security_flag", "通过"),
 36: ("ldm-store engine::mask_is_idempotent_over_output; ldm-core placeholder::scan_multiple_adjacent(保护区)", "通过"),
 37: ("ldm-itest e2e_gap::adjacent_placeholder_zone_kept_while_new_secret_masked", "通过"),
 38: ("ldm-store vault::deterministic + vault_bind_idempotent(单映射)", "通过"),
 39: ("ldm-store vault::vault_bind_idempotent_and_collision_rejects", "通过"),
 40: ("ldm-store vault::type_isolation_same_text", "通过"),
 41: ("ldm-store engine::mask_then_rehydrate_roundtrip; ldm-itest e2e::e2e_downstream_rehydrates_plain_pii", "通过"),
 42: ("ldm-store engine::streaming_reassembles_byte_split_token / streaming_three_chunk_split; ldm-itest e2e::cross_chunk_placeholder_rehydrated_once", "通过"),
 43: ("ldm-store engine::unknown_token_vault_miss; ldm-itest leak_scan::every_error_variant_text_is_secret_free", "通过"),
 44: ("ldm-store engine::plain_text_between_tokens_and_miss_atomicity", "通过"),
 45: ("ldm-codec json_span::no_patch_preserves_buffer_exactly; ldm-itest e2e_gap::no_entity_hit_returns_byte_identical_request", "通过"),
 46: ("ldm-store engine::errors_and_debug_outputs_never_leak_secrets; ldm-itest leak_scan::audit_events_and_errors_never_contain_secrets + panics_do_not_leak_secrets", "通过"),
 # ---- session-isolation ----
 47: ("ldm-itest e2e::no_header_requests_share_no_state(两轮独立+token 稳定)", "通过"),
 48: ("ldm-itest e2e::e2e_downstream_rehydrates_plain_pii(当轮回填)", "通过"),
 49: ("ldm-store sessions::same_header_value_different_tenants_isolated; ldm-itest e2e::trusted_header_key_isolates_tenants", "通过"),
 50: ("ldm-store sessions::rotated_key_fingerprint_new_isolation_domain; ldm-itest e2e::rotated_client_key_changes_fingerprint_domain", "通过"),
 51: ("ldm-itest e2e::headerless_first_prompt_collision_has_isolated_vaults (R2-Q2 回归)", "通过"),
 52: ("结构保证：StateScope 键不含连接/UA/IP 维度(open_request 签名仅 headers+uuid)；行为同 51 的无标头隔离; ldm-itest e2e::no_header_requests_share_no_state", "通过(结构性)"),
 53: ("ldm-itest e2e::prefix_inserted_block_must_redetect(加载状态后独立校验内容身份)", "通过"),
 54: ("ldm-store reuse::no_cross_domain_reads; ldm-itest mutation::mutation_connection_or_content_sharing_leaks_across_requests(危险镜像)", "通过"),
 55: ("ldm-itest e2e_gap(见 trusted_compaction) e2e::trusted_compaction_keeps_vault_but_bumps_generation", "通过"),
 56: ("ldm-itest e2e::untrusted_compaction_header_does_not_change_state; ldm-store sessions::untrusted_header_falls_back_to_none", "通过"),
 57: ("首发无 Hook 形态(Non-Goal)。类型层已预留：core::scope 导出 TokenScope/VaultVisibility 供未来形态对齐；跨形态传递测试另开 change", "阻塞-非首发范围"),
 58: ("同 57。兜底语义已测：未知占位符一律 vault_miss 失败关闭(ldm-store engine::unknown_token_vault_miss)", "阻塞-非首发范围"),
 # ---- tool-calling ----
 59: ("ldm-itest e2e::registered_credential.../mock_mcp...(id/name/结构保留断言); e2e_gap::downstream_401(assistant tool_calls id 保留于第二轮)", "通过"),
 60: ("ldm-mock-mcp::handles_tools_call_preserves_control_fields; ldm-itest e2e::mock_mcp_tools_call_control_fields_untouched", "通过"),
 61: ("ldm-itest e2e_gap::tool_definitions_are_byte_preserved_and_credential_gate_blocks", "通过"),
 62: ("同上(含 sk-syn Key 的 tools → config_safety_error)", "通过"),
 63: ("ldm-store engine::streaming_three_chunk_split; ldm-itest e2e::cross_chunk_placeholder_rehydrated_once; downstream_parallel(Every(6) 任意切)", "通过"),
 64: ("ldm-itest e2e::downstream_parallel_tool_calls_isolated_and_complete; mutation::mutation_merging_parallel_buffers_corrupts_arguments", "通过"),
 65: ("ldm-itest e2e::downstream_parallel(Every(6) 切断转义) + codec::surrogate_pair/escape_roundtrip", "通过"),
 66: ("ldm-itest e2e::registered_credential...(执行器收到真实号码); e2e::number_literal...", "通过"),
 67: ("ldm-itest e2e::number_literal_argument_restored_as_number", "通过"),
 68: ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied; mutation::mutation_skipping_field_whitelist", "通过"),
 69: ("ldm-codec json_span::escape_roundtrip_quotes_backslash; mutation::mutation_disabling_json_escape_breaks_wire", "通过"),
 70: ("ldm-itest e2e_gap::opaque_and_unknown_stream_fields_pass_through_byte_identical", "通过"),
 71: ("ldm-itest e2e::mock_mcp_tools_call_control_fields_untouched(结果再脱敏断言)", "通过"),
 72: ("同上(re_tok contains phone: 跨轮同 token)", "通过"),
 73: ("ldm-itest e2e::unauthorized_tool_and_non_whitelisted_field_denied(拒绝项不执行、其余轮次继续、不伪装成功)", "通过"),
}

scenarios = json.load(io.open(r'D:\Project\LocalDataMask\docs\scenarios.json', encoding='utf-8'))
missing = [i for i in range(len(scenarios)) if i not in M]
if missing:
    print('缺少映射:', missing); sys.exit(1)

rows = []
for i, o in enumerate(scenarios):
    tests, status = M[i]
    assert tests.strip(), f'空测试列 {i}'
    rows.append(f"| {o['capability']} | {o['requirement']} | {o['scenario']} | `{tests}` | {status} |")

header = """# 需求 → 测试追踪矩阵（establish-core-privacy-contracts）

> 生成方式：`python tools/gen_traceability.py`（Scenario 由 `openspec/.../specs/*/spec.md` 机械抽取到 `docs/scenarios.json`）。
> 校验：`ldm-itest::matrix_check` 测试会在每次 `cargo test --workspace` 中核对
> 本矩阵行与 spec.md 场景一一对应、无空行、无未映射。
> 状态含义：通过=已有通过证据；通过(结构性/治理声明)=由类型设计或治理文档+文档校验测试承载；
> 阻塞-非首发范围=首发 Non-Goal，另开 change 时必须有测试后才能改为通过。

| Capability | Requirement | Scenario | 测试 | 状态 |
| --- | --- | --- | --- | --- |
"""
out = header + "\n".join(rows) + "\n"
summary = {}
for i, o in enumerate(scenarios):
    summary[M[i][1]] = summary.get(M[i][1], 0) + 1
out += "\n## 汇总\n\n"
for k, v in summary.items():
    out += f"- {k}: {v}\n"
out += f"- 总计: {len(scenarios)}\n"

io.open(r'D:\Project\LocalDataMask\docs\traceability.md', 'w', encoding='utf-8').write(out)
print('written docs/traceability.md rows =', len(rows))
