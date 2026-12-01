//! 审计不得泄露结构化成员的键：键可能是敏感值，location 契约只允许下标。
use ldm_codec::protocol::Protocol;

use crate::harness::Harness;

#[test]
fn m21_pii_shaped_member_key_never_reaches_audit() {
    let h = Harness::with_trusted_session_header();
    // 键是一个手机号（键不是数据，不该被遮蔽）；值命中键名规则
    let body = br#"{"model":"claude-synthetic","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_use","id":"toolu_1","name":"crm.push","input":{"13800000001":"note","password":"hunter2"}}]}]}"#;
    let hdr = vec![("x-session-id".to_string(), "m21".to_string())];
    // 两次：第一次产生 CacheMiss，第二次产生 CacheHit——两类事件都带 location
    for i in 0..2 {
        let mut ctx = h.open_ctx("c", &hdr, format!("m21-{i}"));
        ctx.protocol = Protocol::Anthropic;
        let _ = h.engine.borrow_mut().mask_request(
            body.as_slice(),
            &ctx,
            &ldm_proxy::RegistryHook(&h.registry),
            &*h.audit,
        );
    }
    let rendered = format!("{:?}", h.audit_events());
    assert!(
        !rendered.contains("13800000001"),
        "成员键（手机号形态）泄露进审计: {rendered}"
    );
    assert!(
        !rendered.contains("password"),
        "成员键泄露进审计: {rendered}"
    );
    // 定位别名仍可用：只含下标
    assert!(
        h.audit_events()
            .iter()
            .filter_map(|e| e.location.as_deref())
            .any(|l| l.contains("input[0]")),
        "定位别名退化，日志不可关联"
    );
}
