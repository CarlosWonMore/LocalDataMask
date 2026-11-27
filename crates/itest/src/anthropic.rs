//! Anthropic Messages 非流式（阶段 2）验收测试。
//!
//! 覆盖 A1–A8 与 P3：请求映射脱敏、`tool_use.input` 对象叶子、`tool_result`、
//! 工具定义凭据闸门、响应回填与鉴权槽裁决、`max_tokens` 必填、流式拒绝、
//! 以及缺 `index` 的 SSE 片段兜底。

use ldm_codec::protocol::{ensure_request_shape, Protocol};
use ldm_core::audit::AuditAction;
use ldm_core::error::MaskError;
use ldm_core::placeholder::find_placeholders;
use ldm_proxy::tools::{Snapshot, StreamTransformer, TextRestore};

use crate::harness::Harness;

const REQ_FIXTURE: &str = "../../fixtures/requests/anthropic_tool.json";

fn anthropic_ctx(h: &Harness, uuid: &str) -> ldm_proxy::RequestCtx {
    let mut ctx = h.open_ctx("c-anth", &[], uuid);
    ctx.protocol = Protocol::Anthropic;
    ctx
}

fn mask(h: &Harness, ctx: &ldm_proxy::RequestCtx, body: &[u8]) -> Vec<u8> {
    h.engine
        .borrow_mut()
        .mask_request(
            body,
            ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap()
}

fn tokens(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body).into_owned();
    find_placeholders(&text)
        .into_iter()
        .map(|(s, e, _, _)| text[s..e].to_string())
        .collect()
}

fn phone_token(body: &[u8]) -> String {
    tokens(body)
        .into_iter()
        .find(|t| t.contains("PHONE"))
        .expect("phone placeholder present")
}

// ---------------- A1 ----------------

#[test]
fn a1_system_text_masked() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "a1");
    let body = std::fs::read(REQ_FIXTURE).unwrap();
    let masked = mask(&h, &ctx, &body);
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains("13800000001"), "上游零明文: {text}");
    assert!(
        text.contains("\"system\": \"客服助手，联系 [[MASK:PHONE:"),
        "system 字符串必须脱敏: {text}"
    );

    // system 为 text 块数组时逐块脱敏
    let body2 = r#"{"model":"claude-synthetic","max_tokens":16,"system":[{"type":"text","text":"联系 13800000001"}],"messages":[{"role":"user","content":"hi"}]}"#.as_bytes();
    let ctx2 = anthropic_ctx(&h, "a1b");
    let masked2 = mask(&h, &ctx2, body2);
    let text2 = String::from_utf8_lossy(&masked2).into_owned();
    assert!(!text2.contains("13800000001"), "system[] 明文泄露: {text2}");
    assert!(
        text2.contains("联系 [[MASK:PHONE:"),
        "system[] 文本必须脱敏: {text2}"
    );
}

// ---------------- A2 ----------------

#[test]
fn a2_tool_use_input_string_and_number_leaves_masked() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "a2");
    let body = std::fs::read(REQ_FIXTURE).unwrap();
    let masked = mask(&h, &ctx, &body);
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains("13800000001"), "input 明文泄露: {text}");
    // 数值叶子必须以带引号字符串占位（数值节点 span 覆盖原文）
    assert!(
        text.contains("\"receiver_phone\": \"[[MASK:PHONE:"),
        "数值叶子脱敏为字符串: {text}"
    );
    assert!(
        text.contains("\"note\": \"联系 [[MASK:PHONE:"),
        "字符串叶子脱敏: {text}"
    );
    // 键序不变
    let p_phone = text.find("\"receiver_phone\"").expect("receiver_phone");
    let p_note = text.find("\"note\"").expect("note");
    assert!(p_phone < p_note, "对象键序被改动: {text}");

    // 嵌套对象 / 数组同样逐叶子命中
    let body2 = r#"{"model":"c","max_tokens":8,"messages":[{"role":"user","content":[{"type":"tool_use","id":"t1","name":"crm.push","input":{"payload":{"phones":["13800000001"]},"recips":[{"phone":"13900000002"}]}}]}]}"#.as_bytes();
    let ctx2 = anthropic_ctx(&h, "a2b");
    let masked2 = mask(&h, &ctx2, body2);
    let text2 = String::from_utf8_lossy(&masked2).into_owned();
    assert!(!text2.contains("13800000001"), "嵌套数组明文: {text2}");
    assert!(!text2.contains("13900000002"), "嵌套对象明文: {text2}");
    assert!(
        text2.matches("[[MASK:PHONE:").count() >= 2,
        "嵌套叶子逐个脱敏: {text2}"
    );
}

// ---------------- A3 ----------------

#[test]
fn a3_tool_result_masked() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "a3");
    let body = std::fs::read(REQ_FIXTURE).unwrap();
    let masked = mask(&h, &ctx, &body);
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(
        text.contains("\"text\": \"上次结果 [[MASK:PHONE:"),
        "tool_result 文本块必须脱敏: {text}"
    );

    // content 为字符串时同样脱敏
    let body2 = r#"{"model":"c","max_tokens":8,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"结果 13800000001"}]}]}"#.as_bytes();
    let ctx2 = anthropic_ctx(&h, "a3b");
    let masked2 = mask(&h, &ctx2, body2);
    let text2 = String::from_utf8_lossy(&masked2).into_owned();
    assert!(
        !text2.contains("13800000001"),
        "tool_result 字符串明文: {text2}"
    );
    assert!(
        text2.contains("\"content\":\"结果 [[MASK:PHONE:"),
        "tool_result 字符串必须脱敏: {text2}"
    );
}

// ---------------- A4 ----------------

#[test]
fn a4_tool_schema_credential_blocks() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "a4");
    let body = r#"{"model":"c","max_tokens":8,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"crm.push","description":"推送","input_schema":{"type":"object","properties":{"api_key":{"type":"string","default":"sk-syn-abcdefghij1234567890"}}}}]}"#.as_bytes();
    let err = h
        .engine
        .borrow_mut()
        .mask_request(
            body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap_err();
    assert!(
        matches!(err, MaskError::ConfigSafetyError { .. }),
        "input_schema 含凭据必须阻断: {err}"
    );
}

// ---------------- A5 ----------------

#[test]
fn a5_response_text_and_input_restored() {
    let mut h = Harness::new();
    h.registry.register_label_only(
        "cred/local/crm",
        "t1",
        "crm",
        vec!["crm.push".into()],
        vec!["headers.authorization".into()],
        "crm",
    );
    let ctx = anthropic_ctx(&h, "a5");
    // 号码只出现在 tool_use.input 的数值叶子里：vault 条目按数字字面量登记，
    // 回填必须回到 JSON 数值类型（可执行形态）。
    let body = r#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":"把验证码发出去"},{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"receiver_phone":13800000001}}]}]}"#.as_bytes();
    let masked = mask(&h, &ctx, body);
    let tok = phone_token(&masked);
    let resp = format!(
        r#"{{"id":"msg_1","type":"message","role":"assistant","model":"claude-synthetic","content":[{{"type":"text","text":"已准备调用 {tok}"}},{{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{{"receiver_phone":"{tok}","headers":{{"authorization":"cred/local/crm"}}}}}}],"stop_reason":"tool_use"}}"#
    );
    h.push_script(mock_llm::Script::Json(resp));
    let client = h.chat(&ctx, body, false).unwrap();
    let text = String::from_utf8_lossy(&client).into_owned();
    assert!(
        text.contains("已准备调用 13800000001"),
        "content[].text 回填: {text}"
    );
    assert!(
        text.contains(r#""receiver_phone":13800000001"#),
        "input 数值按原类型恢复: {text}"
    );
    assert!(!text.contains("[[MASK:"), "客户端不得再见到占位符: {text}");
    assert!(text.contains("cred/local/crm"), "鉴权槽只给标签: {text}");
}

#[test]
fn a5_response_fixture_restores_input_leaves() {
    // 响应夹具：content[].text 原样保留，tool_use.input 的占位符恢复为可执行值，
    // 对象键序不变（receiver_phone 在 headers 之前）。
    let mut h = Harness::new();
    h.registry.register_label_only(
        "cred/local/crm",
        "t1",
        "crm",
        vec!["crm.push".into()],
        vec!["headers.authorization".into()],
        "crm",
    );
    let ctx = anthropic_ctx(&h, "a5f");
    let body = std::fs::read(REQ_FIXTURE).unwrap();
    let masked = mask(&h, &ctx, &body);
    let tok = phone_token(&masked);
    let fixture = std::fs::read_to_string("../../fixtures/responses/anthropic_tool.json").unwrap();
    let resp = fixture.replace("[[MASK:PHONE:AAAAAAAA]]", &tok);
    h.push_script(mock_llm::Script::Json(resp));
    let client = h.chat(&ctx, &body, false).unwrap();
    let text = String::from_utf8_lossy(&client).into_owned();
    assert!(text.contains("已准备调用"), "文本块原样保留: {text}");
    assert!(
        text.contains(r#""receiver_phone": "13800000001""#),
        "input 占位符恢复为可执行值: {text}"
    );
    assert!(!text.contains("[[MASK:"), "客户端不得再见到占位符: {text}");
    let p_phone = text.find("\"receiver_phone\"").expect("receiver_phone");
    let p_headers = text.find("\"headers\"").expect("headers");
    assert!(p_phone < p_headers, "对象键序被改动: {text}");
}

// ---------------- A6 ----------------

#[test]
fn a6_auth_slot_mismatch_keeps_placeholder() {
    let mut h = Harness::new();
    h.registry.register(
        "cred/local/aud-wrong",
        "t1",
        "other-aud",
        b"sk-syn-aud-wrong-1234567890",
        vec!["crm.push".into()],
        vec!["headers.authorization".into()],
        "crm",
    );
    let ctx = anthropic_ctx(&h, "a6");
    let body = r#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":"客户密钥 sk-syn-aud-wrong-1234567890"}]}"#.as_bytes();
    let masked = mask(&h, &ctx, body);
    let tok = tokens(&masked)
        .into_iter()
        .find(|t| t.contains("REF"))
        .expect("credential placeholder present");
    let resp = format!(
        r#"{{"id":"msg_1","type":"message","role":"assistant","model":"claude-synthetic","content":[{{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{{"headers":{{"authorization":"{tok}"}}}}}}],"stop_reason":"tool_use"}}"#
    );
    h.push_script(mock_llm::Script::Json(resp));
    let client = h.chat(&ctx, body, false).unwrap();
    let text = String::from_utf8_lossy(&client).into_owned();
    assert!(text.contains(&tok), "受众不符必须保留占位符: {text}");
    assert!(
        !text.contains("cred/local/aud-wrong"),
        "不得把未授权标签下发给客户端: {text}"
    );
    assert!(
        h.audit_events()
            .iter()
            .any(|e| e.action == AuditAction::ToolRejected),
        "恢复失败必须记 ToolRejected"
    );
}

// ---------------- A7 ----------------

#[test]
fn a7_missing_max_tokens_rejected() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "a7");
    let body = br#"{"model":"c","messages":[{"role":"user","content":"hi"}]}"#;
    let err = h
        .engine
        .borrow_mut()
        .mask_request(
            body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap_err();
    assert!(
        matches!(err, MaskError::MalformedRequest { .. }),
        "缺 max_tokens 必须拒绝而非兜底: {err}"
    );

    let root =
        ldm_codec::json_span::parse(br#"{"model":"c","messages":[],"max_tokens":"1024"}"#).unwrap();
    assert!(
        matches!(
            ensure_request_shape(Protocol::Anthropic, &root),
            Err(MaskError::MalformedRequest { .. })
        ),
        "max_tokens 类型不符必须拒绝"
    );
}

// ---------------- A8 ----------------

#[test]
fn a8_anthropic_streaming_not_supported() {
    let (status, body) = ldm_proxy::route::streaming_not_supported(Protocol::Anthropic, true)
        .expect("Anthropic 流式请求必须被拒绝");
    assert_eq!(status, 400, "Anthropic 流式请求必须是 400");
    assert_eq!(
        body,
        br#"{"type":"error","error":{"type":"invalid_request_error","message":"streaming_not_supported"}}"#
            .to_vec()
    );
    assert!(ldm_proxy::route::streaming_not_supported(Protocol::OpenAi, true).is_none());
    assert!(ldm_proxy::route::streaming_not_supported(Protocol::Anthropic, false).is_none());

    assert_eq!(
        ldm_proxy::route::protocol_for_path("/v1/messages"),
        Some(Protocol::Anthropic)
    );
    assert_eq!(
        ldm_proxy::route::protocol_for_path("/v1/chat/completions"),
        Some(Protocol::OpenAi)
    );
    assert_eq!(ldm_proxy::route::protocol_for_path("/v1/responses"), None);
}

// ---------------- P3 ----------------

#[test]
fn p3_missing_index_falls_back_to_accumulated_count() {
    let snap = Snapshot::default();
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, None, Protocol::OpenAi);
    // 先累积 1 个带 index=0 的调用
    st.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"type\":\"function\",\"function\":{\"name\":\"crm.push\",\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n\n");
    // 再来一个缺 index 的片段：必须落到已累积调用数（1），不得并入 call 0
    st.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"1}\"}}]}}]}\n\n");
    let part = st.finish();
    let mut indexes: Vec<u64> = part.calls.iter().map(|c| c.index).collect();
    indexes.sort_unstable();
    assert_eq!(indexes, vec![0, 1], "缺 index 片段必须独立成第 2 个调用");
    let first = part.calls.iter().find(|c| c.index == 0).expect("call 0");
    assert_eq!(
        first.arguments_masked, "{\"a\":",
        "不得把无 index 片段并入 call 0"
    );
}
