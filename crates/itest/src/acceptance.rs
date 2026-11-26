//! 项目方独立验收回归：这些测试用于验证实施报告未覆盖的外部行为。
//! 修复前允许本模块变红；不得通过删除断言或降低规格使其通过。

use ldm_core::error::MaskError;
use ldm_proxy::credentials::{CredentialRegistry, ExecContext, ExecutionAdapter};
use mock_llm::{MockLlm, Script, SplitPattern};

use crate::harness::*;

fn tokens(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body).into_owned();
    ldm_core::placeholder::find_placeholders(&text)
        .into_iter()
        .map(|(s, e, _, _)| text[s..e].to_string())
        .collect()
}

struct Adapter(CredentialRegistry);
impl ExecutionAdapter for Adapter {
    fn registry(&self) -> &CredentialRegistry {
        &self.0
    }
}

fn credential_adapter() -> Adapter {
    let mut registry = CredentialRegistry::new();
    registry.register(
        "cred/t1/crm",
        "t1",
        "crm-api",
        "sk-syn-acceptance-only",
        vec!["crm.push".into()],
        vec!["headers.authorization".into()],
        "crm",
    );
    Adapter(registry)
}

#[test]
fn acceptance_unknown_credential_target_is_denied() {
    let result = credential_adapter().resolve_secret(
        "cred/t1/crm",
        &ExecContext {
            tool: "crm.push",
            field_path: "headers.authorization",
            tenant: "t1",
            target_service: None,
            is_auth_field: true,
        },
    );
    assert!(
        matches!(result, Err(MaskError::CredentialPolicyDenied { .. })),
        "未知目标不得跳过目标服务与 audience 校验"
    );
}

#[test]
fn acceptance_nonstream_client_receives_executable_tool_arguments() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-accept-json", &[], "accept-json-1");
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let phone = tokens(&masked)
        .into_iter()
        .find(|t| t.contains("PHONE"))
        .unwrap();
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "accept-json-call".into(),
            "crm.lookup".into(),
            format!(r#"{{"phone":"{phone}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "完成")));
    let client = h.chat(&ctx, &body, false).unwrap();
    let text = String::from_utf8_lossy(&client);
    assert!(
        text.contains(PHONE_A),
        "客户端执行路径收到的是占位符而非可执行的真实手机号"
    );
}

#[test]
fn acceptance_stream_client_receives_executable_tool_arguments() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-accept-sse", &[], "accept-sse-1");
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let phone = tokens(&masked)
        .into_iter()
        .find(|t| t.contains("PHONE"))
        .unwrap();
    let events = MockLlm::stream_tool_events(&[
        (
            0,
            "accept-sse-call".into(),
            "crm.lookup".into(),
            r#"{"ph"#.into(),
        ),
        (
            0,
            String::new(),
            String::new(),
            format!(r#"one":"{phone}"}}"#),
        ),
    ]);
    h.push_script(Script::Stream {
        events,
        split: SplitPattern::Every(3),
    });
    h.push_script(Script::Stream {
        events: MockLlm::stream_text_events(&["完成"]),
        split: SplitPattern::Every(5),
    });
    let client = h.chat(&ctx, &body, true).unwrap();
    let text = String::from_utf8_lossy(&client);
    assert!(
        text.contains(PHONE_A),
        "SSE 客户端工具参数也必须恢复，不能只恢复 mock 执行器内部副本"
    );
}

#[test]
fn acceptance_compaction_invalidates_actual_reuse_records() {
    let h = Harness::with_trusted_session_header();
    let headers = vec![("x-session-id".to_string(), "accept-compaction".to_string())];
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let first = h.open_ctx("c-accept-compact", &headers, "accept-compact-1");
    h.engine
        .borrow_mut()
        .mask_request(
            &body,
            &first,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    if let ldm_core::scope::StateScope::Trusted(session) = &first.state {
        h.engine.borrow_mut().sessions.note_compaction(session);
    } else {
        panic!("expected trusted session");
    }
    let second = h.open_ctx("c-accept-compact", &headers, "accept-compact-2");
    let audit = ldm_core::audit::VecAuditSink::new();
    h.engine
        .borrow_mut()
        .mask_request(
            &body,
            &second,
            &ldm_proxy::RegistryHook(&h.registry),
            &audit,
        )
        .unwrap();
    assert!(
        !audit
            .snapshot()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::CacheHit),
        "压缩代次必须实际失效旧前缀/复用记录，不能只递增计数"
    );
}

#[test]
fn acceptance_tool_without_schema_does_not_execute() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-accept-schema", &[], "accept-schema-1");
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let phone = tokens(&masked)
        .into_iter()
        .find(|t| t.contains("PHONE"))
        .unwrap();
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "accept-schema-call".into(),
            "crm.lookup".into(),
            format!(r#"{{"phone":"{phone}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "已拒绝")));
    h.chat(&ctx, &body, false).unwrap();
    assert!(
        h.tool_executions().is_empty(),
        "请求未提供工具 Schema 时不得跳过恢复后校验并直接执行"
    );
}

#[test]
fn acceptance_upstream_error_body_is_sanitized_at_engine_boundary() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-accept-error", &[], "accept-error-1");
    h.push_script(Script::Status {
        code: 401,
        body: format!("upstream echoed {PHONE_A}"),
    });
    let client = h.chat(&ctx, &body, false).unwrap();
    assert!(
        !String::from_utf8_lossy(&client).contains(PHONE_A),
        "任何 Upstream 实现返回的错误体都必须在公共引擎边界清理"
    );
}
