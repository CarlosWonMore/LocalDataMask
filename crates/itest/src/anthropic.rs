//! Anthropic Messages 非流式（阶段 2）验收测试。
//!
//! 覆盖 A1–A8 与 P3：请求映射脱敏、`tool_use.input` 对象叶子、`tool_result`、
//! 工具定义凭据闸门、响应回填与鉴权槽裁决、`max_tokens` 必填、流式拒绝、
//! 以及缺 `index` 的 SSE 片段兜底。

use ldm_codec::protocol::{ensure_request_shape, Protocol};
use ldm_core::audit::AuditAction;
use ldm_core::error::MaskError;
use ldm_core::placeholder::find_placeholders;
use ldm_proxy::tools::{ClientArgsRestorer, Snapshot, StreamTransformer, TextRestore};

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

// ---------------- M11–M16：对象成员形态（add-anthropic-input-object-keyed-rules） ----------------

/// 对象成员形态：键与值是分离的 JSON 节点，键名上下文必须参与判定。
#[test]
fn m11_input_object_member_key_masks_value() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "m11");
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"password":"hunter2","account":"a"}}]}]}"#;
    let text = String::from_utf8_lossy(&mask(&h, &ctx, body)).into_owned();
    assert!(!text.contains("hunter2"), "上游 body 泄露明文: {text}");
    assert!(
        text.contains("\"password\":\"[[MASK:SECRET:"),
        "值未在原位置被遮蔽: {text}"
    );
    // 键名与对象其余字节不变
    assert!(text.contains("\"account\":\"a\""), "其它成员被改写: {text}");
    assert!(text.contains("\"toolu_1\""), "控制字段被改写: {text}");
}

#[test]
fn m12_input_object_member_key_not_in_list_untouched() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "m12");
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"note":"hunter2"}}]}]}"#;
    let masked = mask(&h, &ctx, body);
    assert_eq!(
        String::from_utf8_lossy(&masked),
        String::from_utf8_lossy(body),
        "键未命中且值无敏感形态时不得改写"
    );
}

#[test]
fn m13_input_object_key_is_not_data() {
    // 键本身形似手机号：键不是数据，不得被遮蔽或改写
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "m13");
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"13800000001":"note"}}]}]}"#;
    let masked = mask(&h, &ctx, body);
    assert_eq!(
        String::from_utf8_lossy(&masked),
        String::from_utf8_lossy(body),
        "键被当作数据改写: {}",
        String::from_utf8_lossy(&masked)
    );
}

#[test]
fn m14_nested_input_object_member_masked() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "m14");
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"payload":{"password":"hunter2"}}}]}]}"#;
    let text = String::from_utf8_lossy(&mask(&h, &ctx, body)).into_owned();
    assert!(!text.contains("hunter2"), "嵌套成员泄露: {text}");
    assert!(text.contains("[[MASK:SECRET:"), "嵌套成员未遮蔽: {text}");
}

#[test]
fn m15_number_member_stays_valid_json() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "m15");
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"password":123456}}]}]}"#;
    let masked = mask(&h, &ctx, body);
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains("123456"), "数值成员泄露: {text}");
    let parsed: serde_json::Value = serde_json::from_slice(&masked).expect("非法 JSON");
    assert!(parsed.is_object(), "整体结构被破坏: {text}");
}

#[test]
fn m16_malformed_tool_result_object_is_not_a_leak_channel() {
    // Anthropic 规范不允许 tool_result.content 为对象；不合规形状也不得成为漏检通道
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "m16");
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":{"password":"hunter2"}}]}]}"#;
    let text = String::from_utf8_lossy(&mask(&h, &ctx, body)).into_owned();
    assert!(!text.contains("hunter2"), "不合规形状成为漏检通道: {text}");
}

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
fn a8_anthropic_streaming_enters_stream_path() {
    // 阶段 3：不再有 400 短路，`stream:true` 必须进入流式变换路径并逐帧下发。
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "a8");
    let body = br#"{"model":"claude-synthetic","max_tokens":32,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    h.push_script(mock_llm::Script::Stream {
        events: vec![
            r#"{"type":"message_start","message":{"id":"msg_a8","type":"message","role":"assistant","content":[]}}"#.into(),
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#.into(),
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"你好"}}"#.into(),
            r#"{"type":"content_block_stop","index":0}"#.into(),
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#.into(),
            r#"{"type":"message_stop"}"#.into(),
        ],
        split: mock_llm::SplitPattern::Every(7),
    });
    let client = h
        .chat(&ctx, body, true)
        .expect("stream:true 必须进入流式路径，不得再被 400 短路");
    let text = String::from_utf8_lossy(&client).into_owned();
    assert!(text.contains("\"type\":\"text_delta\""), "{text}");
    assert!(text.contains("你好"), "文本必须透传: {text}");
    assert!(
        !text.contains("streaming_not_supported"),
        "不得再出现阶段 2 的 400 错误体: {text}"
    );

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

// ---------------- 阶段 3：Anthropic SSE ----------------

fn sse_fixture(name: &str) -> String {
    std::fs::read_to_string(format!("../../fixtures/sse/{name}")).unwrap()
}

/// `[[MASK:PHONE:ABCDEFGH]]` -> `ABCDEFGH`
fn token_id(placeholder: &str) -> String {
    placeholder
        .trim_start_matches("[[MASK:")
        .trim_end_matches("]]")
        .rsplit(':')
        .next()
        .unwrap()
        .to_string()
}

fn frames(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .split("\n\n")
        .filter(|f| !f.trim().is_empty())
        .map(str::to_string)
        .collect()
}

fn payload(frame: &str) -> serde_json::Value {
    let data = frame
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim_start))
        .expect("frame has data line");
    serde_json::from_str(data).expect("frame data is json")
}

/// 掩码一份含两个手机号的请求，返回（token1, token2）。
fn two_phone_tokens(h: &Harness, ctx: &ldm_proxy::RequestCtx) -> (String, String) {
    let body = br#"{"model":"claude-synthetic","max_tokens":32,"messages":[{"role":"user","content":"13800000001, 13800000002"}]}"#;
    let masked = mask(h, ctx, body);
    let toks = tokens(&masked);
    assert_eq!(toks.len(), 2, "两个号码必须各得一个 token: {toks:?}");
    (toks[0].clone(), toks[1].clone())
}

#[test]
fn s1_anthropic_text_delta_restores_split_placeholder() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "s1");
    let body = br#"{"model":"claude-synthetic","max_tokens":32,"messages":[{"role":"user","content":"13800000001"}]}"#;
    let masked = mask(&h, &ctx, body);
    let tok = phone_token(&masked);
    let wire = sse_fixture("anthropic_text.sse").replace("AAAAAAAA", &token_id(&tok));

    let snap = h.engine.borrow().snapshot(&ctx);
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, None, Protocol::Anthropic);
    for piece in wire.as_bytes().chunks(7) {
        st.feed(piece);
    }
    let part = st.finish();
    assert!(part.error.is_none(), "文本流不得报错");
    let out_bytes = part.bytes.concat();
    let out = String::from_utf8_lossy(&out_bytes).into_owned();
    assert!(out.contains("13800000001"), "跨帧占位符必须回填: {out}");
    assert!(!out.contains("[[MASK:"), "不得残留占位符: {out}");
    for f in frames(&out_bytes) {
        assert!(f.starts_with("event: "), "帧缺 event 行: {f}");
        assert!(f.contains("\ndata: "), "帧缺 data 行: {f}");
    }
}

#[test]
fn s2_two_tool_calls_accumulate_independently_in_index_order() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "s2");
    let (ta, tb) = two_phone_tokens(&h, &ctx);
    let wire = sse_fixture("anthropic_tools.sse")
        .replace("AAAAAAAA", &token_id(&ta))
        .replace("BBBBBBBB", &token_id(&tb));

    let snap = h.engine.borrow().snapshot(&ctx);
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, None, Protocol::Anthropic);
    for piece in wire.as_bytes().chunks(5) {
        st.feed(piece);
    }
    let part = st.finish();
    assert!(part.error.is_none(), "工具流不得报错");
    let out = part.bytes.concat();
    let fs = frames(&out);

    let mut starts: Vec<(u64, String)> = Vec::new();
    let mut deltas: Vec<(u64, String)> = Vec::new();
    for f in &fs {
        let v = payload(f);
        if v["type"] == "content_block_start" && v["content_block"]["type"] == "tool_use" {
            assert!(f.starts_with("event: content_block_start"), "{f}");
            starts.push((
                v["index"].as_u64().unwrap(),
                v["content_block"]["id"].as_str().unwrap().to_string(),
            ));
        }
        if v["type"] == "content_block_delta" && v["delta"]["type"] == "input_json_delta" {
            assert!(f.starts_with("event: content_block_delta"), "{f}");
            deltas.push((
                v["index"].as_u64().unwrap(),
                v["delta"]["partial_json"].as_str().unwrap().to_string(),
            ));
        }
    }
    assert_eq!(
        starts,
        vec![
            (1, "toolu_syn_01".to_string()),
            (2, "toolu_syn_02".to_string())
        ],
        "合成 start 帧必须按 index 升序"
    );
    assert_eq!(deltas.len(), 2, "每个调用只合成一条完整参数 delta");
    let d1 = deltas.iter().find(|(i, _)| *i == 1).unwrap().1.clone();
    let d2 = deltas.iter().find(|(i, _)| *i == 2).unwrap().1.clone();
    assert!(
        d1.contains(&token_id(&ta)) && !d1.contains(&token_id(&tb)),
        "index 1 参数串了: {d1}"
    );
    assert!(
        d2.contains(&token_id(&tb)) && !d2.contains(&token_id(&ta)),
        "index 2 参数串了: {d2}"
    );
}

#[test]
fn s3_synth_partial_json_parses_to_restored_executable_args() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "s3");
    let (ta, tb) = two_phone_tokens(&h, &ctx);
    let wire = sse_fixture("anthropic_tools.sse")
        .replace("AAAAAAAA", &token_id(&ta))
        .replace("BBBBBBBB", &token_id(&tb));

    let snap = h.engine.borrow().snapshot(&ctx);
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let audit = ldm_core::audit::VecAuditSink::new();
    let schemas = std::collections::HashMap::new();
    let restorer = ClientArgsRestorer {
        ctx: &ctx,
        policies: &h.policies,
        schemas: &schemas,
        snap: &snap,
        registry: &h.registry,
        audit: &audit,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, Some(&restorer), Protocol::Anthropic);
    for piece in wire.as_bytes().chunks(9) {
        st.feed(piece);
    }
    let part = st.finish();
    assert!(part.error.is_none(), "参数恢复不得失败");
    let fs = frames(&part.bytes.concat());

    let mut args: Vec<(u64, serde_json::Value)> = Vec::new();
    for f in &fs {
        let v = payload(f);
        if v["type"] == "content_block_delta" && v["delta"]["type"] == "input_json_delta" {
            let pj = v["delta"]["partial_json"].as_str().unwrap();
            args.push((
                v["index"].as_u64().unwrap(),
                serde_json::from_str(pj).expect("partial_json 必须是完整合法 JSON"),
            ));
        }
    }
    let one = args.iter().find(|(i, _)| *i == 1).expect("index 1");
    let two = args.iter().find(|(i, _)| *i == 2).expect("index 2");
    assert_eq!(
        one.1,
        serde_json::json!({"receiver_phone": "13800000001"}),
        "index 1 参数必须恢复为可执行形态"
    );
    assert_eq!(
        two.1,
        serde_json::json!({"phone": "13800000002"}),
        "index 2 参数必须恢复为可执行形态"
    );
}

#[test]
fn s4_restore_failure_emits_anthropic_error_and_stops() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "s4");
    let (ta, tb) = two_phone_tokens(&h, &ctx);
    let wire = sse_fixture("anthropic_tools.sse")
        .replace("AAAAAAAA", &token_id(&ta))
        .replace("BBBBBBBB", &token_id(&tb));

    let snap = h.engine.borrow().snapshot(&ctx);
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    // 空策略：任何占位符都命中 Forbidden -> 恢复失败（失败关闭）。
    let empty = std::collections::HashMap::new();
    let schemas = std::collections::HashMap::new();
    let audit = ldm_core::audit::VecAuditSink::new();
    let restorer = ClientArgsRestorer {
        ctx: &ctx,
        policies: &empty,
        schemas: &schemas,
        snap: &snap,
        registry: &h.registry,
        audit: &audit,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, Some(&restorer), Protocol::Anthropic);
    for piece in wire.as_bytes().chunks(9) {
        st.feed(piece);
    }
    let part = st.finish();
    assert!(part.error.is_some(), "恢复失败必须报错并失败关闭");
    let out = String::from_utf8_lossy(&part.bytes.concat()).into_owned();
    assert!(
        out.contains("event: error"),
        "必须输出 Anthropic 错误帧: {out}"
    );
    assert!(out.contains("\"type\":\"error\""), "{out}");
    assert!(
        !out.contains("\"type\":\"content_block_start\""),
        "错误帧之后不得再输出正常合成帧: {out}"
    );
    assert!(
        !out.contains("\"type\":\"message_stop\""),
        "错误帧之后不得再输出 message_stop: {out}"
    );
}

#[test]
fn s5_message_delta_and_stop_come_after_all_synth_frames() {
    let h = Harness::new();
    let ctx = anthropic_ctx(&h, "s5");
    let (ta, tb) = two_phone_tokens(&h, &ctx);
    let wire = sse_fixture("anthropic_tools.sse")
        .replace("AAAAAAAA", &token_id(&ta))
        .replace("BBBBBBBB", &token_id(&tb));

    let snap = h.engine.borrow().snapshot(&ctx);
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, None, Protocol::Anthropic);
    for piece in wire.as_bytes().chunks(6) {
        st.feed(piece);
    }
    let part = st.finish();
    assert!(part.error.is_none());
    let out = String::from_utf8_lossy(&part.bytes.concat()).into_owned();
    let last_block_stop = out
        .rfind("\"type\":\"content_block_stop\"")
        .expect("synth content_block_stop");
    let message_delta = out
        .find("\"type\":\"message_delta\"")
        .expect("message_delta");
    let message_stop = out.find("\"type\":\"message_stop\"").expect("message_stop");
    assert!(
        last_block_stop < message_delta,
        "message_delta 必须晚于所有合成块: {out}"
    );
    assert!(
        message_delta < message_stop,
        "message_stop 必须在最后: {out}"
    );
}

#[test]
fn s6_plain_text_stream_is_byte_identical() {
    let plain = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_p\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"你好，世界\"}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
    let snap = Snapshot::default();
    let resolver = TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let mut st = StreamTransformer::with_protocol(&resolver, None, Protocol::Anthropic);
    for piece in plain.as_bytes().chunks(5) {
        st.feed(piece);
    }
    let part = st.finish();
    assert!(part.error.is_none());
    assert_eq!(
        part.bytes.concat(),
        plain.as_bytes(),
        "无工具调用的纯文本流必须逐字节透传"
    );
}
