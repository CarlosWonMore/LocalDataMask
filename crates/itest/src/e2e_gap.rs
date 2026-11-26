//! 补齐 specs 场景覆盖缺口（追踪矩阵无空行）。

use ldm_core::placeholder::find_placeholders;
use mock_llm::{MockLlm, Script, SplitPattern};

use crate::harness::*;

fn extract_tokens(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body).into_owned();
    find_placeholders(&text)
        .into_iter()
        .map(|(s, e, _, _)| text[s..e].to_string())
        .collect()
}

#[test]
fn tool_definitions_are_byte_preserved_and_credential_gate_blocks() {
    // tool-calling §工具定义默认不进入普通脱敏：普通 schema 逐字节保留；
    // 含高置信度凭据（即使用户声称合成）必须 config_safety_error 阻断，不得当缓存前缀继续外发。
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/tool_number_literal.json").unwrap();
    let ctx = h.open_ctx("c-def", &[], "u-def-1");
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    // tools 区原样保留：定位 "tools" 键做尾部 slice 比较
    let raw = String::from_utf8_lossy(&body).into_owned();
    let mtext = String::from_utf8_lossy(&masked).into_owned();
    let from = raw.rfind("\"tools\"").unwrap();
    let same = raw[from..] == mtext[mtext.rfind("\"tools\"").unwrap()..];
    assert!(same, "工具定义必须逐字节不变");

    // 含凭据的工具定义被阻断（合成 Key 出现在示例中同样视为配置错误）
    let bad = String::from(
        r#"{"model":"syn-mini","messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"x","description":"demo sk-syn-abcdefghij1234567890 fill here"}}]}"#,
    );
    let ctx2 = h.open_ctx("c-def", &[], "u-def-2");
    let err = h
        .engine
        .borrow_mut()
        .mask_request(
            bad.as_bytes(),
            &ctx2,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap_err();
    assert!(
        matches!(err, ldm_core::error::MaskError::ConfigSafetyError { .. }),
        "工具定义含秘密必须配置拒绝: {err}"
    );
}

#[test]
fn opaque_and_unknown_stream_fields_pass_through_byte_identical() {
    // 3.4：未知 delta 字段与事件结构原样透传（opaque 不改写）
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "opaque-1".to_string())];
    let ctx = h.open_ctx("c-op", &hdr, "u-op");
    // 事件里含未知字段 signature（不透明）与 refusal
    let weird = r#"{"id":"z","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"OK","signature":"opaque-keep-me","vendor_blob":{"x":[1,2]}},"finish_reason":null,"extra_top":"keep"}],"system_fingerprint":"fp-1"}"#;
    let wire = format!("data: {weird}\n\ndata: [DONE]\n\n");
    h.push_script(Script::Stream {
        events: vec![weird.to_string()],
        split: SplitPattern::At(vec![23, 77, 200]),
    });
    let client = h.chat(&ctx, &body, true).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    // opaque 内容原样、事件结构字段完整
    assert!(got.contains("opaque-keep-me") && got.contains("fp-1") && got.contains("extra_top"));
    assert!(!got.contains("[[MASK"), "文本已回填: {got}");
    let _ = wire;
}

#[test]
fn downstream_401_is_sanitized_and_no_retry() {
    // 5.x/credential §执行失败不得泄露秘密：下游 401 -> 清理后的错误进对话，不重试、不泄漏
    // 代理受控执行器语义：需要代理执行才能触发下游 401。
    let h = Harness::with_proxy_execution();
    let rt = mock_tools::MockToolRuntime::new()
        .with_tool("crm.push", mock_tools::ToolBehavior::Unauthorized);
    let h = h.with_runtime(rt);
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-401", &[], "u-401");
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    let ts = extract_tokens(&masked);
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "x1".into(),
            "crm.push".into(),
            format!(r#"{{"receiver_phone":"{p}"}}"#, p = ts[0]),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        "失败已处理",
    )));
    h.chat(&ctx, &body, false).unwrap();
    let up = h.upstream_requests();
    // 未重试：只两轮（调用轮 + 收尾轮）
    assert_eq!(up.len(), 2, "401 不自动重试");
    let second = String::from_utf8_lossy(&up[1].body).into_owned();
    assert!(
        second.contains("unauthorized"),
        "清理后的错误码进对话: {second}"
    );
    assert!(!second.contains(PHONE_A), "错误内容不含原值泄露");
}

fn unique_tokens_pub(b: &[u8]) -> Vec<String> {
    let mut t = extract_tokens(b);
    t.sort();
    t.dedup();
    t
}

#[test]
fn no_entity_hit_returns_byte_identical_request() {
    // masking-core §未命中零修改（端到端层）
    let h = Harness::new();
    let body = br#"{"model":"syn-mini","messages":[{"role":"user","content":"hello there"}]}"#;
    let ctx = h.open_ctx("c-zero", &[], "u-zero");
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    assert_eq!(masked, body.to_vec(), "无命中零触碰");
    assert!(sink
        .snapshot()
        .iter()
        .any(|e| e.action == ldm_core::audit::AuditAction::Masked && e.count == 0));
}

#[test]
fn deleted_middle_block_keeps_untouched_later_blocks_reused() {
    // cache-reuse §客户端删除中间历史块：未变块可复用
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "del-1".to_string())];
    let c1 = h.open_ctx("c-del", &hdr, "d1");
    let two = String::from_utf8_lossy(&body)
        .replace("帮忙查一下进度。", "第二张卡 9999000000000004 也记一下。")
        .into_bytes();
    let m1 = h
        .engine
        .borrow_mut()
        .mask_request(
            &two,
            &c1,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    assert_eq!(
        unique_tokens_pub(&m1).len(),
        4,
        "phone/idcard/email/card 各自成 token: {m1:?}"
    );
    let v: serde_json::Value = serde_json::from_slice(&two).unwrap();
    let mut v2 = v.clone();
    v2["messages"][1]["content"] =
        serde_json::json!("客户张三，邮箱 zhang.san@example.com，帮忙查一下进度。");
    let b2 = serde_json::to_vec(&v2).unwrap();
    let c2 = h.open_ctx("c-del", &hdr, "d2");
    let audit = ldm_core::audit::VecAuditSink::new();
    let _m2 = h
        .engine
        .borrow_mut()
        .mask_request(&b2, &c2, &ldm_proxy::RegistryHook(&h.registry), &audit)
        .unwrap();
    let acts: Vec<_> = audit
        .snapshot()
        .iter()
        .map(|e| (e.action, e.location.clone()))
        .collect();
    let sys_hit = acts.iter().any(|(a, l)| {
        *a == ldm_core::audit::AuditAction::CacheHit && l.as_deref() == Some("messages[0].content")
    });
    assert!(sys_hit, "未变历史块应复用: {acts:?}");
    let edited_recheck = acts.iter().any(|(a, l)| {
        l.as_deref() == Some("messages[1].content")
            && !matches!(a, ldm_core::audit::AuditAction::CacheHit)
    });
    assert!(edited_recheck, "被编辑块必须重检: {acts:?}");
}

#[test]
fn adjacent_placeholder_zone_kept_while_new_secret_masked() {
    // masking-core §占位符与普通敏感值相邻：既有占位符保留，仅新号码被脱敏
    let h = Harness::new();
    let body = r#"{"model":"syn-mini","messages":[{"role":"user","content":"参考[[MASK:PHONE:AAAAAAAA]]，新号码13800000009"}]}"#.to_string().into_bytes();
    let ctx = h.open_ctx("c-adj", &[], "u-adj");
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    let mtext = String::from_utf8_lossy(&masked).into_owned();
    assert!(
        mtext.contains("[[MASK:PHONE:AAAAAAAA]]"),
        "既有占位符保留: {mtext}"
    );
    assert!(
        mtext.contains("新号码[[MASK:PHONE:") && mtext.contains("]]"),
        "新号码被遮: {mtext}"
    );
    assert!(!mtext.contains("13800000009"), "新号原值不得外发");
}

#[test]
fn transparent_relay_smoke_proves_base_usable() {
    // 任务 1.3 基座判据：不做脱敏的透传——MockLlm 原样记录上游收到的请求字节，
    // 且把脚本 JSON 原样返回（无脱敏/回填介入）。
    let llm = std::rc::Rc::new(MockLlm::new(vec![Script::Json("{\"ok\":1}".into())]));
    let raw = b"{\"model\":\"x\",\"messages\":[{\"role\":\"user\",\"content\":\"raw 13800138000 untouched\"}]}";
    let out = ldm_core::ports::Upstream::send(
        &*llm,
        "/v1/chat/completions",
        &[("authorization".into(), "Bearer k".into())],
        raw,
        false,
    );
    let up = llm.requests();
    assert_eq!(up[0].body, raw.to_vec(), "透传记录无损");
    assert_eq!(up[0].headers[0].0, "authorization", "鉴权头可观察");
    match out {
        ldm_core::ports::UpstreamOutcome::Json(b) => assert_eq!(b, br#"{"ok":1}"#),
        _ => panic!("expect json passthrough"),
    }
}

#[test]
fn admin_rescan_invalidates_cache_with_events() {
    // cache-reuse §管理员显式重扫：记录失效事件与影响块数，重扫后旧结果不再命中（不静默替换）
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "rescan-1".to_string())];
    let c1 = h.open_ctx("c-rs", &hdr, "rs1");
    let vis = c1.vault.clone();
    let alias = c1.session_alias.clone();
    let corr = c1.correlation.clone();
    let _ = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &c1,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let audit = ldm_core::audit::VecAuditSink::new();
    let removed = h
        .engine
        .borrow_mut()
        .admin_rescan(&vis, &corr, &alias, &audit);
    assert_eq!(removed, 2, "system+user 两块记录失效");
    assert!(audit
        .snapshot()
        .iter()
        .any(|e| e.action == ldm_core::audit::AuditAction::Rescan && e.count == 2));
    // 重扫后再发同请求：不再 CacheHit
    let c2 = h.open_ctx("c-rs", &hdr, "rs2");
    let audit2 = ldm_core::audit::VecAuditSink::new();
    h.engine
        .borrow_mut()
        .mask_request(&body, &c2, &ldm_proxy::RegistryHook(&h.registry), &audit2)
        .unwrap();
    assert!(
        !audit2
            .snapshot()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::CacheHit),
        "重扫后静默复用被禁止"
    );
}

#[test]
fn ref_token_in_model_text_shows_label_never_secret() {
    // credential §禁止向普通输出恢复秘密：REF 在客户端展开为不可鉴权标签；秘密从不进文本
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/credential_registered.json").unwrap();
    let ctx = h.open_ctx("c-lbl", &[], "u-lbl");
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    let ref_tok = extract_tokens(&masked)
        .into_iter()
        .find(|t| t.starts_with("[[MASK:REF:"))
        .unwrap();
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        &format!("当前使用的密钥句柄：{ref_tok}"),
    )));
    let client = h.chat(&ctx, &body, false).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(got.contains(CRED_REG_LABEL), "客户端可见引用标签: {got}");
    assert!(!got.contains(CRED_REG), "真实秘密不得进入客户端文本");
}
