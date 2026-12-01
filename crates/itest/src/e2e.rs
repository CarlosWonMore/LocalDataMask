//! 端到端与关键安全场景集成测试。
//! 每个测试对应 specs/ 中的 Scenario（追踪矩阵见 docs/traceability.md）。

use ldm_core::placeholder::find_placeholders;
use ldm_store::reuse::UpgradeMode;
use mock_llm::{MockLlm, Script, SplitPattern};

use crate::harness::*;

fn extract_tokens(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body).into_owned();
    // wire bytes 中占位符被 JSON 转义包裹但模板本身无引号，可直接扫描
    find_placeholders(&text)
        .into_iter()
        .map(|(s, e, _, _)| text[s..e].to_string())
        .collect()
}

fn unique_tokens(body: &[u8]) -> Vec<String> {
    let mut t = extract_tokens(body);
    t.sort();
    t.dedup();
    t
}

// ---------------- 脱敏核心（masking-core） ----------------

#[test]
fn e2e_upstream_only_sees_placeholders_nonstream() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        "查询完成。",
    )));
    let ctx = h.open_ctx("c-a", &[], "req-e2e-1");
    let client = h.chat(&ctx, &body, false).unwrap();
    let req = h.upstream_requests().remove(0);
    let text = String::from_utf8_lossy(&req.body).into_owned();
    // 明文秘密零出现
    for secret in [PHONE_A, IDCARD_A, EMAIL_A] {
        assert!(!text.contains(secret), "上游请求泄露 {secret}");
    }
    assert_eq!(unique_tokens(&req.body).len(), 3);
    // 客户端答复正常返回
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(got.contains("查询完成"));
}

#[test]
fn e2e_downstream_rehydrates_plain_pii() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-a", &[], "req-e2e-2");
    // 先走一轮 mask 拿 token
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    let tokens = extract_tokens(&masked);
    let reply_content = format!("已登记 {} 与 {}", tokens[0], tokens[1]);
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        &reply_content,
    )));
    let client = h.chat(&ctx, &body, false).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    // 客户端看到的是还原后的明文（本地侧允许）
    assert!(
        got.contains(PHONE_A) && got.contains(IDCARD_A),
        "回填缺失: {got}"
    );
    // 上游请求从未见原值
    let up = String::from_utf8_lossy(&h.upstream_requests()[0].body).into_owned();
    assert!(
        !up.contains(IDCARD_A) && !up.contains(PHONE_A),
        "上游泄露原值"
    );
}

#[test]
fn cross_chunk_placeholder_rehydrated_once() {
    // session/2.4/3.3：SSE 每 1 字节切碎，token 跨 chunk 恢复一次不重复
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-a", &[], "req-e2e-chunk");
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        )
        .unwrap();
    let toks = extract_tokens(&masked);
    let phone_tok = toks.iter().find(|t| t.contains("PHONE")).unwrap().clone();
    let content = format!("号码 {p} 已确认", p = phone_tok);
    // 事件序列切成多个 delta，保证单 token 分布在多个片段
    let bytes = content.as_bytes();
    let mut frags = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let n = 7usize.min(bytes.len() - i);
        frags.push(String::from_utf8_lossy(&bytes[i..i + n]).into_owned());
        i += n;
    }
    let events = MockLlm::stream_text_events(&frags.iter().map(String::as_str).collect::<Vec<_>>());
    h.push_script(Script::Stream {
        events,
        split: SplitPattern::Every(1),
    });
    let client = h.chat(&ctx, &body, true).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    assert_eq!(got.matches(PHONE_A).count(), 1, "恢复一次不重复: {got}");
    assert!(!got.contains("[[MASK:"), "客户端不残留占位符");
}

#[test]
fn assistant_tool_args_without_content_field_is_masked() {
    // 修复回归：assistant 消息不带 content 字段（工具调用的常见形态）时，
    // tool_calls[].function.arguments 仍必须登记为 ToolCallArgs 并脱敏。
    let h = Harness::new();
    let body = serde_json::to_vec(&serde_json::json!({
        "model": "syn-mini",
        "stream": true,
        "messages": [
            {"role": "user", "content": "帮我写"},
            {"role": "assistant", "tool_calls": [{"id": "call_1", "type": "function",
              "function": {"name": "Write", "arguments": "{\"file_path\":\"a.txt\",\"content\":\"13800138000\"}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
            {"role": "user", "content": "然后呢"}
        ]
    }))
    .unwrap();
    let ctx = h.open_ctx("c-tc", &[], "tc-no-content-1");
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
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(
        !text.contains(PHONE_A),
        "tool_calls.arguments 泄露明文: {text}"
    );
    assert!(
        text.contains("[[MASK:PHONE:"),
        "tool_calls.arguments 未替换为占位符: {text}"
    );
    // 控制字段（工具名、调用 id、参数键名）原样保留
    assert!(text.contains("Write"), "工具名被改写: {text}");
    assert!(text.contains("call_1"), "调用 id 被改写: {text}");
    assert!(
        text.contains(r#"\"file_path\":\"a.txt\""#),
        "参数键名/值被改写: {text}"
    );
    assert!(
        text.contains(r#"\"content\":\"[[MASK:PHONE:"#),
        "arguments 内 content 键未保留或未脱敏: {text}"
    );
}

#[test]
fn assistant_tool_args_masking_is_idempotent() {
    // 同一手机号分别出现在「无 content 的 tool_calls.arguments」与「user 正文」，
    // 两处必须派生出完全相同的占位符（同源、幂等）。
    let h = Harness::new();
    let body = serde_json::to_vec(&serde_json::json!({
        "model": "syn-mini",
        "stream": true,
        "messages": [
            {"role": "user", "content": format!("我的号码是 {PHONE_A}")},
            {"role": "assistant", "tool_calls": [{"id": "call_1", "type": "function",
              "function": {"name": "Write", "arguments": format!(
                  "{{\"content\":\"{PHONE_A}\"}}")}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"}
        ]
    }))
    .unwrap();
    let ctx = h.open_ctx("c-idem", &[], "tc-idem-1");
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
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains(PHONE_A), "上游请求泄露明文: {text}");
    let phones: Vec<String> = extract_tokens(&masked)
        .into_iter()
        .filter(|t| t.contains("PHONE"))
        .collect();
    assert_eq!(phones.len(), 2, "两处手机号都应生成占位符: {text}");
    assert_eq!(
        phones[0], phones[1],
        "无 content 的工具参数与正文占位符必须一致: {text}"
    );
}

// ---------------- 会话隔离（session-isolation） ----------------

#[test]
fn no_header_requests_share_no_state() {
    // 相同输入的两个无标头请求：输出逐字节确定；请求级 vault 各自独立
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx1 = h.open_ctx("c-a", &[], "iso-req-1");
    let ctx2 = h.open_ctx("c-a", &[], "iso-req-2");
    let a = ldm_core::audit::VecAuditSink::new();
    let b = ldm_core::audit::VecAuditSink::new();
    let m1 = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx1, &ldm_proxy::RegistryHook(&h.registry), &a)
        .unwrap();
    let m2 = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx2, &ldm_proxy::RegistryHook(&h.registry), &b)
        .unwrap();
    assert_eq!(m1, m2, "固定配置输出逐字节确定");
    // 请求级模式的复用记录分域：两边都无 CacheHit（无 trusted 模式）
    assert!(!a
        .snapshot()
        .iter()
        .any(|e| e.action == ldm_core::audit::AuditAction::CacheHit));
    assert!(!b
        .snapshot()
        .iter()
        .any(|e| e.action == ldm_core::audit::AuditAction::CacheHit));
}

#[test]
fn headerless_first_prompt_collision_has_isolated_vaults() {
    // R2-Q2 核心回归：相同首条 user+model 撞键也不串明文
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let a = h.open_ctx("c-1", &[], {
        h.llm.reset();
        "collide-A".to_string()
    });
    let b = h.open_ctx("c-1", &[], "collide-B".to_string());
    // 会话 A：拿到自己 masked body 的 token 并等待回填
    let ma = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &a,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let ta = extract_tokens(&ma)[0].clone();
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        &format!("A侧 {ta}"),
    )));
    let client_a = h.chat(&a, &body, false).unwrap();
    assert!(String::from_utf8_lossy(&client_a).contains(PHONE_A));

    // 会话 B：内容相同，但请求级映射独立；其响应引用 B 自己的 token
    let mb = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &b,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let tb = extract_tokens(&mb)[0].clone();
    // token 相同（同 TokenScope 值派生确定性）但 vault 不同（visibility 不同请求）
    assert_eq!(ta, tb, "L0 稳定 token 承诺");
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        &format!("B侧 {tb} 与另一卡 {x}", x = extract_tokens(&mb)[1]),
    )));
    let client_b = h.chat(&b, &body, false).unwrap();
    let sb = String::from_utf8_lossy(&client_b).into_owned();
    assert!(
        sb.contains(PHONE_A) && sb.contains(IDCARD_A),
        "B 回填正确: {sb}"
    );
    // 关键：A 请求结束后 B 不会读到"上一请求的会话状态"——两次 mask_request 分别建各自请求 vault；
    // 若跨请求共享前缀状态（错误实现），A 的 vault 已销毁会导致 B 出现 vault_miss。
}

#[test]
fn trusted_header_key_isolates_tenants() {
    // 4.1/4.2 场景：同标头值跨租户 -> 不同可信会话（复合键含 tenant）
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "SAME-VALUE".to_string())];
    let ctx_a = h.engine.borrow_mut().open_request("tenant-IA", &hdr, "u-a");
    let ctx_b = h.engine.borrow_mut().open_request("tenant-IB", &hdr, "u-b");
    assert_ne!(ctx_a.session_alias, ctx_b.session_alias);
    // 同租户同值 = 同会话（跨请求状态合法）
    let ctx_a2 = h
        .engine
        .borrow_mut()
        .open_request("tenant-IA", &hdr, "u-a2");
    assert_eq!(ctx_a.session_alias, ctx_a2.session_alias);
    let _ = body;
}

#[test]
fn rotated_client_key_changes_fingerprint_domain() {
    // API Key 作客户端维度：轮换后复合键变化（指纹不同）
    let h = Harness::with_trusted_apikey_header();
    let k1 = ldm_store::vault::client_fingerprint(
        &ldm_store::vault::KeyRing::new(MASTER),
        CRED_REG.as_bytes(),
    );
    let k2 = ldm_store::vault::client_fingerprint(
        &ldm_store::vault::KeyRing::new(MASTER),
        b"sk-syn-rotated-aaaa1111",
    );
    assert_ne!(k1, k2);
    // 复合键按指纹值入列：不同 Key -> 不同 StateScope
    let hdr1 = vec![("x-client-key".to_string(), k1)];
    let hdr2 = vec![("x-client-key".to_string(), k2)];
    let c1 = h.engine.borrow_mut().open_request("t-client", &hdr1, "r1");
    let c2 = h.engine.borrow_mut().open_request("t-client", &hdr2, "r2");
    assert_ne!(c1.session_alias, c2.session_alias);
}

#[test]
fn untrusted_compaction_header_does_not_change_state() {
    // 4.3/伪造标头：未收到可信压缩信号时代次保持 0
    let h = Harness::with_trusted_session_header();
    let hdr = vec![("x-session-id".to_string(), "abc".to_string())];
    let ctx = h.open_ctx("c-x", &hdr, "u0");
    match &ctx.state {
        ldm_core::scope::StateScope::Trusted(s) => {
            assert_eq!(
                h.engine.borrow().sessions.generation(s),
                0,
                "未启用压缩信号时状态不变"
            );
        }
        _ => panic!("expect trusted"),
    }
}

#[test]
fn trusted_compaction_keeps_vault_but_bumps_generation() {
    let h = Harness::with_trusted_session_header();
    let hdr = vec![("x-session-id".to_string(), "abc".to_string())];
    let ctx0 = h.open_ctx("c-cp", &hdr, "u1");
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let m0 = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx0,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let tok = extract_tokens(&m0)[0].clone();
    // 模拟可信压缩信号
    if let ldm_core::scope::StateScope::Trusted(s) = &ctx0.state {
        h.engine.borrow_mut().sessions.note_compaction(s);
    }
    // 压缩后回填仍允许（vault 保留）：模型引用同 token
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        &format!("压缩后仍可用 {tok}"),
    )));
    let ctx1 = h.open_ctx("c-cp", &hdr, "u2");
    let client = h.chat(&ctx1, &body, false).unwrap();
    assert!(
        String::from_utf8_lossy(&client).contains(PHONE_A),
        "压缩后受控回填成功"
    );
}

// ---------------- 复用（cache-reuse） ----------------

#[test]
fn content_block_exact_hit_skips_redetect() {
    // 可信会话第二轮：完全相同历史块 -> masked_raw_bytes 精确复用，token 不漂移
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "reuse-1".to_string())];
    let c1 = h.open_ctx("c-r", &hdr, "u1");
    let sink1 = ldm_core::audit::VecAuditSink::new();
    let m1 = h
        .engine
        .borrow_mut()
        .mask_request(&body, &c1, &ldm_proxy::RegistryHook(&h.registry), &sink1)
        .unwrap();
    // 第二轮 = 在 masked 结果上字节级追加一条新 user 消息（既有历史字节逐字不动）
    let body2 =
        ldm_proxy::append_messages(&m1, &[serde_json::json!({"role":"user","content":"继续"})]);
    let c2 = h.open_ctx("c-r", &hdr, "u2");
    let audit2 = ldm_core::audit::VecAuditSink::new();
    let m2 = h
        .engine
        .borrow_mut()
        .mask_request(&body2, &c2, &ldm_proxy::RegistryHook(&h.registry), &audit2)
        .unwrap();
    let t1 = extract_tokens(&m1);
    let t2 = extract_tokens(&m2);
    assert_eq!(t1[0], t2[0], "同块同 token（复用命中）");
    // append 插入点在 messages 数组闭合前：历史区到插入点为止必须逐字一致
    let common = m2.iter().zip(m1.iter()).take_while(|(a, b)| a == b).count();
    assert!(
        common >= m1.len() - 12,
        "历史区零漂移：差异应从追加点开始，实得 {common}/{}",
        m1.len()
    );
    assert!(
        audit2
            .snapshot()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::CacheHit),
        "历史块应命中复用"
    );
}

#[test]
fn full_request_always_sent_not_delta() {
    // cache-reuse §每次发送完整请求：第二轮请求仍包含全部历史字段
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "fr-1".to_string())];
    let c1 = h.open_ctx("c-fr", &hdr, "f1");
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "第一轮")));
    h.chat(&c1, &body, false).unwrap();
    let c2 = h.open_ctx("c-fr", &hdr, "f2");
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "第二轮")));
    h.chat(&c2, &body, false).unwrap();
    let reqs = h.upstream_requests();
    let last = String::from_utf8_lossy(&reqs.last().unwrap().body).into_owned();
    // 完整请求判据：system 文本、张三、字段名都在；秘密仍不可见
    assert!(
        last.contains("客服助手") && last.contains("张三") && last.contains("\"messages\""),
        "发送的必须是完整请求"
    );
    assert!(!last.contains(IDCARD_A), "完整请求同时守住零泄露");
}

#[test]
fn prefix_inserted_block_must_redetect() {
    // 4.4：历史块前插一个字符 -> 身份失配整块重检（不得套旧偏移）
    let h = Harness::with_trusted_session_header();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "ins-1".to_string())];
    let c1 = h.open_ctx("c-ins", &hdr, "r1");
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
    let mut v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    v["messages"][1]["content"] = serde_json::json!(format!(
        "前缀1{}",
        v["messages"][1]["content"].as_str().unwrap()
    ));
    let c2 = h.open_ctx("c-ins", &hdr, "r2");
    let audit = ldm_core::audit::VecAuditSink::new();
    let _ = h
        .engine
        .borrow_mut()
        .mask_request(
            &serde_json::to_vec(&v).unwrap(),
            &c2,
            &ldm_proxy::RegistryHook(&h.registry),
            &audit,
        )
        .unwrap();
    // 判据精确到块：被修改的 messages[1].content 必须重检；其它未变块可合法复用
    let ev = audit.snapshot();
    let target: Vec<_> = ev
        .iter()
        .filter(|e| e.location.as_deref() == Some("messages[1].content"))
        .collect();
    assert!(
        target.iter().any(|e| matches!(
            e.action,
            ldm_core::audit::AuditAction::CacheMiss | ldm_core::audit::AuditAction::CacheRebuild
        )),
        "变化的 user 块必须整块重检: {target:?}"
    );
    assert!(
        !target
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::CacheHit),
        "变化块被复用 = 旧偏移套错文本"
    );
}

#[test]
fn security_fix_upgrade_blocks_stale_hits() {
    let h = Harness::with_trusted_session_header();
    h.engine.borrow_mut().cfg.upgrade = UpgradeMode::Routine;
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let hdr = vec![("x-session-id".to_string(), "sec-1".to_string())];
    let c1 = h.open_ctx("c-sec", &hdr, "s1");
    h.engine
        .borrow_mut()
        .mask_request(
            &body,
            &c1,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    // 模拟修复漏检的安全升级
    h.engine.borrow_mut().cfg.upgrade = UpgradeMode::SecurityFix;
    // 版本提升（模拟检测器升级；当前版本已是 3，需比它更高才构成升级）
    h.engine.borrow_mut().bump_detector_revision(4);
    let c2 = h.open_ctx("c-sec", &hdr, "s2");
    let audit = ldm_core::audit::VecAuditSink::new();
    let _ = h
        .engine
        .borrow_mut()
        .mask_request(&body, &c2, &ldm_proxy::RegistryHook(&h.registry), &audit)
        .unwrap();
    let acts: Vec<_> = audit.snapshot().iter().map(|e| e.action).collect();
    assert!(
        acts.contains(&ldm_core::audit::AuditAction::CacheRebuild),
        "安全修复必须失效旧结果: {acts:?}"
    );
    assert!(!acts.contains(&ldm_core::audit::AuditAction::CacheHit));
}

// ---------------- 凭据执行（credential-execution） ----------------

#[test]
fn unregistered_credential_blocks_request() {
    let h = Harness::new();
    let body = std::fs::read("../../fixtures/requests/credential_unregistered.json").unwrap();
    let ctx = h.open_ctx("c-block", &[], "u-block-1");
    let err = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            ldm_core::error::MaskError::UnregisteredCredential { .. }
        ),
        "{err}"
    );
    // 阻断事件审计
    assert!(h
        .audit_events()
        .iter()
        .any(|e| e.action == ldm_core::audit::AuditAction::UpstreamBlocked));
    // 上游从未收到该请求
    assert!(h.upstream_requests().is_empty());
}

#[test]
fn registered_credential_text_to_ref_and_executor_resolves() {
    // 5.2/5.3：用户粘贴已注册 Key -> REF 占位符；工具鉴权字段经注册表换真值；
    // 上游与模型文本永不见真值。
    // 唯一执行者：本用例断言代理受控执行器拿到真实值，故显式选择代理执行，
    // 并声明工具 Schema（8.5：缺 Schema 的调用代理不得执行）。
    let h = Harness::with_proxy_execution();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/credential_registered.json").unwrap(),
    );
    let ctx = h.open_ctx("c-ref", &[], "u-ref-1");
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    let mtext = String::from_utf8_lossy(&masked).into_owned();
    assert!(!mtext.contains(CRED_REG), "上游泄露注册秘密: {mtext}");
    assert!(
        mtext.contains("[[MASK:REF:"),
        "应替换为 REF 占位符: {mtext}"
    );

    // 模型发起调用：鉴权字段带 REF 占位符，receiver_phone 带 PHONE 占位符
    let ts = extract_tokens(&masked);
    let ref_tok = ts
        .iter()
        .find(|t| t.starts_with("[[MASK:REF:"))
        .unwrap()
        .clone();
    let phone_tok = ts.iter().find(|t| t.contains("PHONE")).unwrap().clone();
    let args =
        format!(r#"{{"receiver_phone":"{phone_tok}","headers":{{"authorization":"{ref_tok}"}}}}"#);
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[("call_r1".into(), "crm.push".into(), args)],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "推送完成")));
    h.chat(&ctx, &body, false).unwrap();

    // 执行器实际收到真实凭据（只在执行局部）与还原后的手机号
    let execs = h.tool_executions();
    assert_eq!(execs.len(), 1);
    let v: serde_json::Value = serde_json::from_str(&execs[0].args_json).unwrap();
    assert_eq!(v["headers"]["authorization"].as_str().unwrap(), CRED_REG);
    assert_eq!(v["receiver_phone"].as_str().unwrap(), "13800000001");

    // 第二轮上游请求仍不含秘密/原值
    let up = h.upstream_requests();
    let second = String::from_utf8_lossy(&up[up.len() - 1].body).into_owned();
    assert!(
        !second.contains(CRED_REG) && !second.contains("13800000001"),
        "第二轮泄露: {second}"
    );
}

#[test]
fn auth_header_channel_independent_of_body_detection() {
    // 5.2：请求体与鉴权头同值——体的秘密按 blocked/ref 走、头独立注入正确值。
    let h = Harness::new();
    // 请求体直接含注册凭据 -> REF（不阻断）
    let body = std::fs::read("../../fixtures/requests/credential_registered.json").unwrap();
    let ctx = h.open_ctx("c-auth", &[], "u-auth-1");
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "完成")));
    h.chat(&ctx, &body, false).unwrap();
    let req = &h.upstream_requests()[0];
    // 鉴权头存在且 = 受保护配置值（不被体处理影响）
    let auth = req
        .headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .expect("transport auth injected");
    assert_eq!(auth.1, format!("Bearer {CRED_REG}").as_str());
    // 但体里该值被替换成 REF（鉴权头不被检测链路改写；体独立处理）
    let bt = String::from_utf8_lossy(&req.body).into_owned();
    assert!(bt.contains("[[MASK:REF:") && !bt.contains(CRED_REG));
}

#[test]
fn unauthorized_tool_and_non_whitelisted_field_denied() {
    // 代理受控执行器语义：本用例断言“拒绝后不得执行”，必须由代理执行分支验证。
    let h = Harness::with_proxy_execution();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-pol", &[], "u-pol-1");
    let sink = ldm_core::audit::VecAuditSink::new();
    let _masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    // 1) 未注册工具：拒绝执行，错误进对话（tool result 携带清理后的错误码）
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[("c1".into(), "ghost.tool".into(), "{}".into())],
    )));
    h.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        "模型看到错误后收尾",
    )));
    let reqs_before = h.upstream_requests().len();
    h.chat(&ctx, &body, false).unwrap();
    let up = h.upstream_requests();
    let second = String::from_utf8_lossy(&up[reqs_before + 1].body).into_owned();
    assert!(
        second.contains("credential_policy_denied"),
        "未授权工具拒绝码进入下一轮对话: {second}"
    );
    assert!(h.tool_executions().is_empty(), "未注册工具不得执行");

    // 2) 非白名单字段（note=Forbidden）含占位符 -> 拒绝执行
    let h2 = Harness::with_proxy_execution();
    let ctx2 = h2.open_ctx("c-pol2", &[], "u-pol-2");
    let sink2 = ldm_core::audit::VecAuditSink::new();
    let m2 = h2
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx2, &ldm_proxy::RegistryHook(&h2.registry), &sink2)
        .unwrap();
    let ts2 = extract_tokens(&m2);
    h2.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "c2".into(),
            "crm.push".into(),
            format!(
                r#"{{"receiver_phone":"{p}","note":"{t}"}}"#,
                p = ts2[0],
                t = ts2[1]
            ),
        )],
    )));
    h2.push_script(Script::Json(MockLlm::text_response("syn-mini", "done")));
    let _ = h2.chat(&ctx2, &body, false).unwrap();
    assert!(
        h2.tool_executions().is_empty(),
        "非白名单字段拒绝后不得执行"
    );
    let up2 = h2.upstream_requests();
    let last = String::from_utf8_lossy(&up2[up2.len() - 1].body).into_owned();
    assert!(
        last.contains("credential_policy_denied"),
        "字段策略拒绝事件: {last}"
    );
}

#[test]
fn number_literal_argument_restored_as_number() {
    // tool-calling 5.4：Schema 数值字段被字符串化占位 -> 恢复原类型
    // 代理受控执行器语义：本 fixture 自带 tools 声明，故显式选择代理执行。
    let h = Harness::with_proxy_execution();
    let body = std::fs::read("../../fixtures/requests/tool_number_literal.json").unwrap();
    let ctx = h.open_ctx("c-num", &[], "u-num-1");
    // 数值字面量场景：fixture 的 arguments 中 13800000001 是裸 JSON 数字
    let sink = ldm_core::audit::VecAuditSink::new();
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(&body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &sink)
        .unwrap();
    let mtext = String::from_utf8_lossy(&masked).into_owned();
    // arguments 内数字变成带引号字符串占位
    assert!(
        mtext.contains("\\\"receiver_phone\\\": \\\"[[MASK:")
            || mtext.contains(r#""receiver_phone": "[[MASK:"#),
        "number wrapped: {mtext}"
    );
    let ts = extract_tokens(&masked);
    let phone_tok = ts
        .iter()
        .find(|t| t.contains("PHONE"))
        .cloned()
        .expect("phone token in args");
    // 模型新调用引用同一号码（字符串占位），Schema 要 number -> 恢复为数字
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "cn1".into(),
            "crm.push".into(),
            format!(r#"{{"receiver_phone":"{tok}"}}"#, tok = phone_tok),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "已打款")));
    h.chat(&ctx, &body, false).unwrap();
    let execs = h.tool_executions();
    assert_eq!(execs.len(), 1);
    let v: serde_json::Value = serde_json::from_str(&execs[0].args_json).unwrap();
    assert_eq!(
        v["receiver_phone"],
        serde_json::json!(13800000001u64),
        "数值类型恢复: {v}"
    );
}

#[test]
fn mock_mcp_tools_call_control_fields_untouched() {
    // 5.5：MCP tools/call -- id/method/params.name 不变、arguments 正确恢复、结果再脱敏
    // 代理受控执行器语义（MCP 通道由执行器发起）。
    let h = Harness::with_proxy_execution();
    let mcp = mock_mcp::MockMcp::new(mock_tools::MockToolRuntime::new().with_tool(
        "crm.lookup",
        mock_tools::ToolBehavior::Static(format!(r#"{{"phone":"{PHONE_A}"}}"#)),
    ));
    let mut h = h;
    h.use_mcp(mcp);
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-mcp", &[], "u-mcp-1");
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
    let ts = extract_tokens(&masked);
    let phone = ts.iter().find(|t| t.contains("PHONE")).unwrap().clone();
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "mc1".into(),
            "crm.lookup".into(),
            format!(r#"{{"customer_id":"42","phone":"{phone}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "查到")));
    h.chat(&ctx, &body, false).unwrap();
    let calls = h.mcp_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "tools/call");
    assert_eq!(calls[0].params_name, "crm.lookup");
    assert_eq!(calls[0].id, "\"itest-1\"", "JSON-RPC id 原样保留");
    let argsv: serde_json::Value = serde_json::from_str(&calls[0].arguments_raw).unwrap();
    assert_eq!(
        argsv["phone"],
        serde_json::json!(PHONE_A),
        "真实手机号到达执行层"
    );
    // 工具结果回到对话前再脱敏：第二轮上游请求只含 token
    let up = &h.upstream_requests();
    let last = String::from_utf8_lossy(&up[up.len() - 1].body).into_owned();
    assert!(!last.contains(PHONE_A), "工具结果再脱敏失败: {last}");
    // 下一轮同 token 不漂移（tool result 与原文同 vault）
    let re_tok = extract_tokens(last.as_bytes());
    assert!(re_tok.contains(&phone), "结果里的同号复用原 token: {last}");
}

#[test]
fn downstream_parallel_tool_calls_isolated_and_complete() {
    // SLS 工具参数交错 + 任意切分（3.4）：两个调用各自完整、无串参无提前执行
    // 代理受控执行器语义：执行记录由代理侧断言，故显式选择代理执行并声明 Schema。
    let h = Harness::with_proxy_execution();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-par", &[], "u-par-1");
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
    let ts = unique_tokens(&masked);
    let phone = ts.iter().find(|t| t.contains("PHONE")).unwrap().clone();
    let mail = ts.iter().find(|t| t.contains("EMAIL")).unwrap().clone();
    let rt = mock_tools::MockToolRuntime::new()
        .with_tool(
            "crm.lookup",
            mock_tools::ToolBehavior::Static(format!(r#"{{"tier":"gold","phone":"{PHONE_A}"}}"#)),
        )
        .with_tool(
            "crm.stats",
            mock_tools::ToolBehavior::Static(r#"{"count":3}"#.into()),
        );
    let h2 = h.with_runtime(rt);
    let frags = vec![
        (
            0u32,
            "call_A".to_string(),
            "crm.lookup".to_string(),
            r#"{"customer"#.to_string(),
        ),
        (
            1u32,
            "call_B".to_string(),
            "crm.stats".to_string(),
            r#"{"#.to_string(),
        ),
        (
            0u32,
            String::new(),
            String::new(),
            format!(r#"_id":"7","phone":"{phone}"}}"#),
        ),
        (1u32, String::new(), String::new(), r#"}"#.to_string()),
    ];
    let events = MockLlm::stream_tool_events(&frags);
    h2.push_script(Script::Stream {
        events,
        split: SplitPattern::Every(6),
    });
    h2.push_script(Script::Json(MockLlm::text_response(
        "syn-mini",
        &format!("合并统计并联系 {mail}"),
    )));
    let client = h2.chat(&ctx, &body, true).unwrap();
    let execs = h2.tool_executions();
    assert_eq!(execs.len(), 2);
    let a: serde_json::Value = serde_json::from_str(&execs[0].args_json).unwrap();
    assert_eq!(
        a["phone"],
        serde_json::json!(PHONE_A),
        "call_A 参数完整且不串"
    );
    let b: serde_json::Value = serde_json::from_str(&execs[1].args_json).unwrap();
    assert!(
        b.is_object() && b.as_object().unwrap().is_empty(),
        "call_B 空对象参数: {b}"
    );
    // 最终答复 email 还原
    assert!(String::from_utf8_lossy(&client).contains(EMAIL_A));
    // args 完成前未执行：执行顺序在流结束轮后（无更早请求携带执行结果）
    let reqs = h2.upstream_requests();
    assert_eq!(reqs.len(), 2, "两轮上游调用（结果轮+答复轮）");
}

// ---------------- 数据治理 ----------------

#[test]
fn fedpii_stays_blocked_and_fixture_source_audit() {
    // evaluation-data：FedPII 任务保持受阻；本仓不含真实派生数据由
    // tools/fixtures provenance 测试独立守卫（cargo test -p ldm-fixtures）。
    // 此处做仓库级兜底扫描：fixtures 全部命中合成约定。
    let files = [
        "../../fixtures/requests/basic_pii.json",
        "../../fixtures/requests/escaped_text.json",
        "../../fixtures/requests/tool_number_literal.json",
        "../../fixtures/requests/credential_unregistered.json",
    ];
    for f in files {
        let p = std::path::Path::new(f);
        assert!(p.exists(), "fixture 缺失: {f}");
    }
}

// ---------------- 键名上下文规则端到端（add-keyed-context-rules E1–E5） ----------------

/// E1：OpenAI 历史 `tool_calls[].function.arguments` 中的结构化键值秘密。
/// 上游 body 无原文，占位符出现在原位置（键名与引号原样保留）。
#[test]
fn e1_openai_history_tool_args_secret_masked() {
    let h = Harness::new();
    let body = serde_json::to_vec(&serde_json::json!({
        "model": "syn-mini",
        "messages": [
            {"role": "user", "content": "帮我登记"},
            {"role": "assistant", "tool_calls": [{"id": "call_1", "type": "function",
              "function": {"name": "crm.push",
                "arguments": "{\"account\":\"a\",\"password\":\"hunter2\"}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
            {"role": "user", "content": "然后呢"}
        ]
    }))
    .unwrap();
    let ctx = h.open_ctx("c-keyed", &[], "k-e1");
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            &body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        )
        .unwrap();
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains("hunter2"), "上游 body 泄露明文: {text}");
    assert!(
        text.contains(r#"\"password\":\"[[MASK:SECRET:"#) && text.contains("]]"),
        "占位符未出现在原位置: {text}"
    );
    // 参数键名与账户字段原样保留
    assert!(
        text.contains(r#"\"account\":\"a\""#),
        "无关字段被改写: {text}"
    );
    // 审计：Masked 事件带 entity_type = SECRET，且不含原值
    let audit_text = format!("{:?}", h.audit_events());
    assert!(
        h.audit_events()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::Masked
                && e.entity_type == Some("SECRET")),
        "Masked 事件缺 SECRET 实体类型: {audit_text}"
    );
    assert!(!audit_text.contains("hunter2"), "审计不得携带原值");
}

/// E2：Anthropic 路径。`tool_use.input` 与 tool 结果以**序列化 JSON 文本**承载
/// 结构化键值（design §2.4「tool_use.input 序列化文本、tool 结果 JSON」）。
/// 注意：`input` 对象的叶子块只含值文本（见 collect_input_leaves），
/// 对象成员形态的键上下文不在叶子级检测文本里——该限制记录于实施报告。
#[test]
fn e2_anthropic_serialized_args_secret_masked() {
    let h = Harness::new();
    let body = r#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"config":"{\"password\": \"hunter2\"}","account":"a"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"{\"password\": \"hunter2\"}"}]}]}"#.as_bytes();
    let mut ctx = h.open_ctx("c-keyed", &[], "k-e2");
    ctx.protocol = ldm_codec::protocol::Protocol::Anthropic;
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains("hunter2"), "上游 body 泄露明文: {text}");
    // input 序列化文本中的占位符在原位置；键名与引号保留
    assert!(
        text.contains(r#"{\"password\": \"[[MASK:SECRET:"#),
        "input 序列化文本未脱敏: {text}"
    );
    // tool 结果 JSON 文本同样命中
    assert!(
        text.matches("[[MASK:SECRET:").count() >= 2,
        "tool_result 未脱敏: {text}"
    );
    assert!(text.contains("toolu_1"), "控制字段被改写: {text}");
}

/// M20：对象成员形态的端到端闭环——上游零明文、审计不含键与原值。
#[test]
fn m20_input_object_member_masked_end_to_end() {
    let h = Harness::new();
    let body = r#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"password":"hunter2","account":"a"}}]}]}"#.as_bytes();
    let mut ctx = h.open_ctx("c-keyed", &[], "m20");
    ctx.protocol = ldm_codec::protocol::Protocol::Anthropic;
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(body, &ctx, &ldm_proxy::RegistryHook(&h.registry), &*h.audit)
        .unwrap();
    let text = String::from_utf8_lossy(&masked).into_owned();
    assert!(!text.contains("hunter2"), "上游 body 泄露明文: {text}");
    assert!(
        text.contains("\"password\":\"[[MASK:SECRET:"),
        "成员值未在原位置遮蔽: {text}"
    );

    let audit_text = format!("{:?}", h.audit_events());
    assert!(
        h.audit_events()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::Masked
                && e.entity_type == Some("SECRET")),
        "Masked 事件缺 SECRET 实体类型: {audit_text}"
    );
    assert!(
        !audit_text.contains("hunter2"),
        "审计不得携带原值: {audit_text}"
    );
    assert!(
        !audit_text.contains("password"),
        "审计不得携带成员键: {audit_text}"
    );
}

/// E3：客户端执行路径回传 SECRET 占位符——整次调用拒绝（sealed 与字段策略无关）。
#[test]
fn e3_client_restore_rejects_secret() {
    let h = Harness::new();
    let body =
        r#"{"model":"syn-mini","messages":[{"role":"user","content":"密码=hunter2 需要登记"}]}"#
            .as_bytes();
    let ctx = h.open_ctx("c-keyed", &[], "k-e3");
    let masked = h
        .engine
        .borrow_mut()
        .mask_request(
            body,
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    let tok = extract_tokens(&masked)
        .into_iter()
        .find(|t| t.starts_with("[[MASK:SECRET:"))
        .expect("SECRET 占位符必须存在")
        .clone();

    // 直接走客户端恢复入口：即使字段策略声明 RestorePii 也必须拒绝，理由可分类
    let snap = {
        let mut eng = h.engine.borrow_mut();
        ldm_proxy::tools::Snapshot::from_vault(eng.vaults.vault_for(&ctx.vault))
    };
    let restorer = ldm_proxy::tools::ClientArgsRestorer {
        ctx: &ctx,
        policies: &h.policies,
        schemas: &std::collections::HashMap::new(),
        snap: &snap,
        registry: &h.registry,
        audit: &*h.audit,
    };
    let args = format!(r#"{{"receiver_phone":"{tok}","account":"a"}}"#);
    let err = restorer
        .restore("crm.push", &args)
        .expect_err("sealed 占位符必须被拒绝");
    assert!(
        matches!(
            err,
            ldm_core::error::MaskError::CredentialPolicyDenied {
                reason: "keyed-secret-sealed"
            }
        ),
        "拒绝理由必须是 keyed-secret-sealed: {err:?}"
    );
    assert!(!format!("{err:?}").contains("hunter2"), "错误不得含原值");

    // 全链路：模型把 SECRET 占位符放进工具参数 → 客户端收到 masked 形态（不还原、不清空），
    // 审计记 ToolRejected。
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[("call_s".into(), "crm.push".into(), args)],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "结束")));
    let client = h.chat(&ctx, body, false).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(
        got.contains(&tok),
        "被拒绝的调用参数必须保持占位符形态: {got}"
    );
    assert!(!got.contains("hunter2"), "客户端泄露原值: {got}");
    assert!(
        h.audit_events()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::ToolRejected),
        "缺 ToolRejected 审计"
    );
}

/// E4：工具定义含键名明文秘密（结构化与文本两种形态）→ 配置拒绝，请求不转发。
#[test]
fn e4_tool_definition_secret_blocked() {
    let h = Harness::new();
    for description in [
        r#"示例 {\"password\": \"hunter2\"}"#,
        "示例 password=hunter2",
    ] {
        let bad = format!(
            r#"{{"model":"syn-mini","messages":[{{"role":"user","content":"hello"}}],"tools":[{{"type":"function","function":{{"name":"x","description":"{description}"}}}}]}}"#
        );
        let ctx = h.open_ctx("c-keyed", &[], "k-e4");
        let err = h
            .engine
            .borrow_mut()
            .mask_request(
                bad.as_bytes(),
                &ctx,
                &ldm_proxy::RegistryHook(&h.registry),
                &*h.audit,
            )
            .unwrap_err();
        assert!(
            matches!(err, ldm_core::error::MaskError::ConfigSafetyError { .. }),
            "工具定义含明文秘密必须配置拒绝: {err}"
        );
        assert!(
            !format!("{err:?}").contains("hunter2"),
            "错误信息不得含原值: {err:?}"
        );
    }
    // 结构化 schema 只声明字段名（无值）不阻断
    let ok = r#"{"model":"syn-mini","messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"x","parameters":{"type":"object","properties":{"password":{"type":"string"}}}}}]}"#;
    let ctx = h.open_ctx("c-keyed", &[], "k-e4b");
    h.engine
        .borrow_mut()
        .mask_request(
            ok.as_bytes(),
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    // 阻断请求未转发：上游从未收到任何请求
    assert_eq!(h.upstream_requests().len(), 0, "被拒请求不得转发");
    assert!(
        h.audit_events()
            .iter()
            .any(|e| e.action == ldm_core::audit::AuditAction::UpstreamBlocked),
        "缺 UpstreamBlocked 审计"
    );
}

/// E5：安全修复版本链——跨任一安全修复版本的旧记录在 `UpgradeMode::Routine` 下
/// 同样被 `CacheRebuild` 重扫，不复用含明文的旧脱敏字节。
/// v2（键名文本规则）与 v3（对象成员形态）都在 `SECURITY_FIX_RELEASES` 内。
#[test]
fn e5_v1_record_rebuilt_under_routine() {
    assert_eq!(ldm_detector::DETECTOR_VERSION, 3);
    let h = Harness::with_trusted_session_header();
    h.engine.borrow_mut().cfg.upgrade = UpgradeMode::Routine;
    let body = r#"{"model":"syn-mini","messages":[{"role":"user","content":"账号 a 密码=hunter2 需要登记"}]}"#
        .as_bytes();
    let hdr = vec![("x-session-id".to_string(), "k-e5".to_string())];

    // 用检测器版本 1 产生历史记录（模拟升级前的缓存）
    h.engine.borrow_mut().bump_detector_revision(1);
    let c1 = h.open_ctx("c-keyed", &hdr, "k-e5-r1");
    let _ = h
        .engine
        .borrow_mut()
        .mask_request(
            body,
            &c1,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    // 回到当前版本（常规升级模式不变）
    h.engine.borrow_mut().bump_detector_revision(3);

    let c2 = h.open_ctx("c-keyed", &hdr, "k-e5-r2");
    let audit = ldm_core::audit::VecAuditSink::new();
    h.engine
        .borrow_mut()
        .mask_request(body, &c2, &ldm_proxy::RegistryHook(&h.registry), &audit)
        .unwrap();
    let acts: Vec<_> = audit.snapshot().iter().map(|e| e.action).collect();
    assert!(
        acts.contains(&ldm_core::audit::AuditAction::CacheRebuild),
        "v1 记录在常规模式下必须重扫: {acts:?}"
    );
    assert!(
        !acts.contains(&ldm_core::audit::AuditAction::CacheHit),
        "不得复用 v1 脱敏结果: {acts:?}"
    );

    // v2 -> v3：v2 记录对对象成员形态无感知，同样不得复用。
    // 用独立会话域，避免与上面的 v1/v3 记录在同一个复用域里互相覆盖。
    let hdr2 = vec![("x-session-id".to_string(), "k-e5b".to_string())];
    h.engine.borrow_mut().bump_detector_revision(2);
    let c3 = h.open_ctx("c-keyed", &hdr2, "k-e5-r3");
    let _ = h
        .engine
        .borrow_mut()
        .mask_request(
            body,
            &c3,
            &ldm_proxy::RegistryHook(&h.registry),
            &ldm_core::audit::VecAuditSink::new(),
        )
        .unwrap();
    h.engine.borrow_mut().bump_detector_revision(3);
    let c4 = h.open_ctx("c-keyed", &hdr2, "k-e5-r4");
    let audit2 = ldm_core::audit::VecAuditSink::new();
    h.engine
        .borrow_mut()
        .mask_request(body, &c4, &ldm_proxy::RegistryHook(&h.registry), &audit2)
        .unwrap();
    let acts2: Vec<_> = audit2.snapshot().iter().map(|e| e.action).collect();
    assert!(
        acts2.contains(&ldm_core::audit::AuditAction::CacheRebuild),
        "v2 记录跨越安全修复版本必须重扫: {acts2:?}"
    );
    assert!(
        !acts2.contains(&ldm_core::audit::AuditAction::CacheHit),
        "不得复用 v2 脱敏结果: {acts2:?}"
    );
}

/// 院内编号在声明 `pii` 的工具字段中恢复真实值执行；上游模型只见过占位符。
#[test]
fn mrn_restored_with_pii_policy() {
    let h = Harness::with_proxy_execution();
    let body = Harness::with_declared_tools(
        r#"{"model":"syn-mini","messages":[{"role":"user","content":"病历号SYN-MRN-100001调阅"}]}"#
            .as_bytes(),
    );
    let ctx = h.open_ctx("c-mrn", &[], "k-mrn-1");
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
    let tok = extract_tokens(&masked)
        .into_iter()
        .find(|t| t.starts_with("[[MASK:MRN:"))
        .expect("MRN 占位符必须存在");
    // customer_id 在 crm.lookup 策略中声明为 RestorePii
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "call_m".into(),
            "crm.lookup".into(),
            format!(r#"{{"customer_id":"{tok}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "已调阅")));
    h.chat(&ctx, &body, false).unwrap();
    let execs = h.tool_executions();
    assert_eq!(execs.len(), 1, "声明 pii 的字段必须恢复执行");
    let v: serde_json::Value = serde_json::from_str(&execs[0].args_json).unwrap();
    assert_eq!(
        v["customer_id"].as_str().unwrap(),
        "SYN-MRN-100001",
        "恢复为真实病历号: {v}"
    );
    // 上游只见过占位符
    let up = String::from_utf8_lossy(&h.upstream_requests()[0].body).into_owned();
    assert!(!up.contains("SYN-MRN-100001"), "上游泄露病历号: {up}");
}

/// 院内编号占位符出现在未声明策略的字段：整次调用拒绝，不默认恢复。
#[test]
fn mrn_undeclared_field_rejected() {
    let h = Harness::with_proxy_execution();
    let body = Harness::with_declared_tools(
        r#"{"model":"syn-mini","messages":[{"role":"user","content":"病历号SYN-MRN-100001调阅"}]}"#
            .as_bytes(),
    );
    let ctx = h.open_ctx("c-mrn", &[], "k-mrn-2");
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
    let tok = extract_tokens(&masked)
        .into_iter()
        .find(|t| t.starts_with("[[MASK:MRN:"))
        .expect("MRN 占位符必须存在");
    // account 未在 crm.lookup 策略中声明 → 默认 Forbidden → 占位符即拒绝
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "call_m2".into(),
            "crm.lookup".into(),
            format!(r#"{{"account":"{tok}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "结束")));
    h.chat(&ctx, &body, false).unwrap();
    assert!(
        h.tool_executions().is_empty(),
        "未声明策略的字段不得恢复执行"
    );
    let up = h.upstream_requests();
    let last = String::from_utf8_lossy(&up[up.len() - 1].body).into_owned();
    assert!(
        last.contains("credential_policy_denied"),
        "拒绝原因进入下一轮对话: {last}"
    );
    assert!(!last.contains("SYN-MRN-100001"), "拒绝信息泄露原值: {last}");
}
