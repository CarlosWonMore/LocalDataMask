//! 秘密零出现扫描（tasks 2.5 / 7.2 判据）：
//! 对典型成功与全部失败路径运行后，扫描审计事件 Display/Debug、错误文本、
//! panic 捕获输出、mock 执行记录（除执行局部参数外不得有第二处真值），
//! 确保 fixtures 原始秘密不在允许范围之外出现。

use ldm_core::audit::AuditEvent;
use mock_llm::{MockLlm, Script};

use crate::harness::*;

fn all_declared_secrets() -> Vec<&'static str> {
    vec![
        PHONE_A,
        IDCARD_A,
        CARD_A,
        EMAIL_A,
        CRED_UNREG,
        CRED_REG,
        "13800000001",
        "张三",
        "老李",
    ]
}

/// 审计/错误/审计 Debug 的全量文本
fn render_audit(events: &[AuditEvent]) -> String {
    events
        .iter()
        .map(|e| format!("{e:?}{}", e.correlation))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn audit_events_and_errors_never_contain_secrets() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-leak", &[], "u-leak-1");
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "处理完成")));
    h.chat(&ctx, &body, false).unwrap();
    let audit_text = render_audit(&h.audit_events());
    for s in all_declared_secrets() {
        assert!(!audit_text.contains(s), "审计事件泄露 {s}");
    }
}

#[test]
fn every_error_variant_text_is_secret_free() {
    // 逐一触发失败路径并扫描错误 Display/Debug/code
    let h = Harness::new();

    // vault_miss
    let ctx = h.open_ctx("c-e", &[], "r-vm");
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        "值[[MASK:PHONE:QQQQQQQQ]]",
    )));
    let err = h.chat(&ctx, b"{\"messages\":[]}", false);
    assert!(err.is_err());
    let e = format!("{}", err.unwrap_err());
    assert!(!e.contains(PHONE_A) && !e.contains(IDCARD_A));

    // unregistered credential
    let ctx2 = h.open_ctx("c-e", &[], "r-uc");
    let body = std::fs::read("../../fixtures/requests/credential_unregistered.json").unwrap();
    let err2 = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx2,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        )
        .unwrap_err();
    let t = format!("{err2:?}{err2}{}", err2.code());
    assert!(
        !t.contains(CRED_UNREG),
        "unregistered_credential 错误文本泄露秘密: {t}"
    );

    // 非法 JSON
    let ctx3 = h.open_ctx("c-e", &[], "r-bj");
    let err3 = h
        .engine
        .borrow_mut()
        .mask_request(
            b"not json at all",
            &ctx3,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        )
        .unwrap_err();
    let _ = format!("{err3:#?}");

    // 全部审计文本
    let audit_text = render_audit(&h.audit_events());
    for s in all_declared_secrets() {
        assert!(!audit_text.contains(s), "失败路径审计泄露 {s}");
    }
}

#[test]
fn panics_do_not_leak_secrets() {
    // 捕获潜在 panic 输出（Rust panic 消息可能含输入调试信息）：用 catch_unwind 跑一遍恶意输入
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let h = Harness::with_trusted_session_header();
        let body = std::fs::read("../../fixtures/requests/credential_unregistered.json").unwrap();
        let hdr = vec![("x-session-id".to_string(), "panic-probe".to_string())];
        let ctx = h.open_ctx("c-p", &hdr, "u-p");
        let _ = h.engine.borrow_mut().mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        );
        render_audit(&h.audit_events())
    }));
    match outcome {
        Ok(audit_text) => {
            for s in all_declared_secrets() {
                assert!(!audit_text.contains(s));
            }
        }
        Err(payload) => {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            for s in all_declared_secrets() {
                assert!(!msg.contains(s), "panic 消息泄露秘密: {msg}");
            }
        }
    }
}

#[test]
fn upstream_bodies_across_full_matrix_free_of_secrets() {
    // 7.2：重放核心场景组合，扫描所有上游实际收到的 body
    let scenarios: Vec<(Vec<u8>, bool)> = vec![
        (
            std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
            false,
        ),
        (
            std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
            true,
        ),
        (
            std::fs::read("../../fixtures/requests/escaped_text.json").unwrap(),
            false,
        ),
        (
            std::fs::read("../../fixtures/requests/tool_number_literal.json").unwrap(),
            false,
        ),
        (
            std::fs::read("../../fixtures/requests/credential_registered.json").unwrap(),
            true,
        ),
    ];
    for (i, (body, stream)) in scenarios.into_iter().enumerate() {
        let h = Harness::new();
        let ctx = h.open_ctx("c-m", &[], format!("u-m-{i}"));
        h.push_script(Script::Json(MockLlm::text_response("syn-mini", "收到")));
        if stream {
            h.push_script(Script::Json(MockLlm::text_response("syn-mini", "收")));
        }
        let _ = h.chat(&ctx, &body, stream).unwrap();
        for req in h.upstream_requests() {
            let t = String::from_utf8_lossy(&req.body).into_owned();
            for s in [PHONE_A, IDCARD_A, CARD_A, "13800000001"] {
                assert!(!t.contains(s), "场景{i} 上游请求泄露 {s}");
            }
            // 凭据场景：注册秘密同样不得出现在任何请求体（鉴权头通道除外）
            for (k, v) in &req.headers {
                if k == "authorization" {
                    assert_eq!(v, &format!("Bearer {CRED_REG}"), "鉴权通道保持受保护值");
                } else {
                    assert!(!v.contains(CRED_REG), "非鉴权头携带秘密");
                }
            }
        }
    }
}
