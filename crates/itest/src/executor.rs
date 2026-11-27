//! 唯一执行者语义（tasks 8.1 / 8.2 / 8.5）。
//!
//! 一个 tool_call 只允许交给一方执行：代理受控执行器，或客户端。
//! 本模块锁定三条不可退让的约束：
//! 1. 客户端执行模式下，代理**零工具执行**，且下发参数必须是可执行形态；
//! 2. 代理执行模式下，代理消化调用，**不得**再向客户端下发可执行参数（防双执行）；
//! 3. 代理执行但请求未声明该工具 Schema 时失败关闭，零副作用。

use mock_llm::{MockLlm, Script};

use crate::harness::*;

fn tokens(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body).into_owned();
    ldm_core::placeholder::find_placeholders(&text)
        .into_iter()
        .map(|(s, e, _, _)| text[s..e].to_string())
        .collect()
}

#[test]
fn client_executor_mode_never_executes_locally() {
    // 默认执行者=客户端：代理恢复参数下发，但绝不本地执行同一调用。
    let h = Harness::new();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-single-a", &[], "single-a-1");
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
            "single-a-call".into(),
            "crm.lookup".into(),
            format!(r#"{{"phone":"{phone}"}}"#),
        )],
    )));
    let client = h.chat(&ctx, &body, false).unwrap();
    // 客户端拿到可执行参数（8.1）
    assert!(
        String::from_utf8_lossy(&client).contains(PHONE_A),
        "客户端必须收到可执行参数"
    );
    // 且代理一次都没执行（唯一执行者）
    assert!(
        h.tool_executions().is_empty(),
        "客户端为执行者时代理不得重复执行同一调用"
    );
}

#[test]
fn proxy_executor_mode_does_not_hand_client_executable_args() {
    // 代理为执行者时，同一调用不得再以可执行形态下发（否则构成双执行）。
    let h = Harness::with_proxy_execution();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-single-b", &[], "single-b-1");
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
            "single-b-call".into(),
            "crm.lookup".into(),
            format!(r#"{{"phone":"{phone}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "完成")));
    let client = h.chat(&ctx, &body, false).unwrap();
    // 代理确实执行了（它是唯一执行者）
    assert_eq!(h.tool_executions().len(), 1, "代理应作为唯一执行者执行一次");
    // 客户端拿不到任何可执行的真实值（避免双执行与泄露）
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(
        !got.contains(PHONE_A),
        "代理执行时不得把可执行参数再下发: {got}"
    );
    // 且客户端输出里不得出现真实凭据秘密
    assert!(!got.contains(CRED_REG), "客户端可见输出泄露秘密: {got}");
}

#[test]
fn proxy_executor_requires_declared_schema_fail_closed() {
    // 8.5：代理模式下请求未声明该工具 Schema -> 拒绝执行，零副作用。
    let h = Harness::with_proxy_execution();
    let body = std::fs::read("../../fixtures/requests/basic_pii.json").unwrap();
    let ctx = h.open_ctx("c-single-c", &[], "single-c-1");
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
            "single-c-call".into(),
            "crm.lookup".into(),
            format!(r#"{{"phone":"{phone}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "已拒绝")));
    h.chat(&ctx, &body, false).unwrap();
    assert!(
        h.tool_executions().is_empty(),
        "缺 Schema 时不得跳过校验直接执行"
    );
    // 错误必须可分类、可关联，且不含任何真实值
    let up = h.upstream_requests();
    let last = String::from_utf8_lossy(&up[up.len() - 1].body).into_owned();
    assert!(
        last.contains("invalid_tool_json"),
        "缺 Schema 应给出可分类错误: {last}"
    );
    assert!(!last.contains(PHONE_A), "错误内容不得回显原值: {last}");
}

#[test]
fn restored_args_must_pass_declared_schema() {
    // 8.5 姊妹用例：请求声明了该工具 Schema，但恢复后的参数类型不符 ->
    // 宁可拒绝执行也不把不合规参数交给工具。
    let h = Harness::with_proxy_execution();
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read("../../fixtures/requests/basic_pii.json").unwrap())
            .unwrap();
    // 只覆盖 tools：receiver_phone 严格要求 number（宽松的 ["integer","string"] 不会触发）。
    value["tools"] = serde_json::json!([{
        "type": "function",
        "function": {"name": "crm.push", "parameters": {
            "type": "object",
            "properties": {"receiver_phone": {"type": "number"}},
            "required": ["receiver_phone"]
        }}
    }]);
    let body = serde_json::to_vec(&value).unwrap();
    let ctx = h.open_ctx("c-schema-type", &[], "schema-type-1");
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
    let phone_token = tokens(&masked)
        .into_iter()
        .find(|t| t.contains("PHONE"))
        .unwrap();
    // 参数是 JSON 字符串形态的占位符：恢复后仍是字符串，而 Schema 要求 number。
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "schema-type-call".into(),
            "crm.push".into(),
            format!(r#"{{"receiver_phone":"{phone_token}"}}"#),
        )],
    )));
    h.push_script(Script::Json(MockLlm::text_response("syn-mini", "已拒绝")));
    h.chat(&ctx, &body, false).unwrap();
    assert!(
        h.tool_executions().is_empty(),
        "恢复后类型不符时必须拒绝执行，零副作用"
    );
    // 错误必须以机器可分类的形态写回对话（Schema 校验失败分类为
    // schema_validation_failed；invalid_tool_json 只覆盖缺 Schema/JSON 非法）。
    let up = h.upstream_requests();
    let last = String::from_utf8_lossy(&up[up.len() - 1].body).into_owned();
    assert!(
        last.contains("schema_validation_failed"),
        "类型不符应给出可分类错误: {last}"
    );
    assert!(!last.contains(PHONE_A), "错误内容不得回显原值: {last}");
}

#[test]
fn client_executor_mode_auth_slot_gets_ref_label_not_secret() {
    // 客户端执行：AuthSlot 字段的 REF 占位符只能被替换成引用标签，
    // 秘密真实值必须留在代理进程内（tools.rs RestoreMode::Client 分支）。
    // 只有含注册凭据原文的 fixture 才会脱敏出 REF 占位符。
    let h = Harness::new();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/credential_registered.json").unwrap(),
    );
    let ctx = h.open_ctx("c-authorized-1", &[], "authorized-1");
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
    let all = tokens(&masked);
    let ref_token = all.iter().find(|t| t.contains("REF")).unwrap().clone();
    let phone = all.iter().find(|t| t.contains("PHONE")).unwrap().clone();
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "authorized-call".into(),
            "crm.push".into(),
            format!(
                r#"{{"receiver_phone":"{phone}","headers":{{"authorization":"{ref_token}"}}}}"#
            ),
        )],
    )));
    let client = h.chat(&ctx, &body, false).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(got.contains(CRED_REG_LABEL), "客户端应收到引用标签: {got}");
    assert!(!got.contains(CRED_REG), "客户端不得收到真实秘密: {got}");
    assert!(
        !got.contains(&ref_token),
        "占位符必须被替换，不得原样下发: {got}"
    );
    assert!(
        h.tool_executions().is_empty(),
        "客户端为执行者时代理不得本地执行"
    );
}

#[test]
fn label_only_credential_restores_auth_slot() {
    // 1.5 / S1+S4：serve 只装载标签（无秘密材料）时，客户端执行模式仍能把
    // AuthSlot 占位符恢复成 cred/... 标签，且代理零执行、零秘密外流。
    //
    // 构造分两步：先用含秘密的默认注册表脱敏拿到 REF 占位符，再换仅标签注册表
    // 跑 chat（重复脱敏幂等，不会触发 unregistered_credential）。
    let mut h = Harness::new();
    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/credential_registered.json").unwrap(),
    );
    let ctx = h.open_ctx("c-label-only", &[], "label-only-1");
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
    let all = tokens(&masked);
    let ref_token = all.iter().find(|t| t.contains("REF")).unwrap().clone();
    let phone = all.iter().find(|t| t.contains("PHONE")).unwrap().clone();

    let mut labels = ldm_proxy::CredentialRegistry::new();
    labels.register_label_only(
        CRED_REG_LABEL,
        "t1",
        "crm",
        vec!["crm.push".into()],
        vec!["headers.authorization".into()],
        "crm",
    );
    h.registry = labels;

    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "label-only-call".into(),
            "crm.push".into(),
            format!(
                r#"{{"receiver_phone":"{phone}","headers":{{"authorization":"{ref_token}"}}}}"#
            ),
        )],
    )));
    let client = h.chat(&ctx, &masked, false).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(got.contains(CRED_REG_LABEL), "客户端应收到引用标签: {got}");
    assert!(!got.contains(CRED_REG), "客户端不得收到真实秘密: {got}");
    assert!(
        !got.contains(&ref_token),
        "占位符必须被替换，不得原样下发: {got}"
    );
    assert!(
        h.tool_executions().is_empty(),
        "客户端为执行者时代理不得本地执行"
    );

    // 反向守卫：仅仅标签凭据也必须通过注册表校验。同一标签换成跨租户注册后，
    // 客户端出口必须拒绝恢复（保留占位符），证明确实走了 registry 查找。
    let mut wrong_tenant = ldm_proxy::CredentialRegistry::new();
    wrong_tenant.register_label_only(
        CRED_REG_LABEL,
        "t2",
        "crm",
        vec!["crm.push".into()],
        vec!["headers.authorization".into()],
        "crm",
    );
    h.registry = wrong_tenant;
    h.push_script(Script::Json(MockLlm::tool_response(
        "syn-mini",
        &[(
            "label-only-cross-tenant".into(),
            "crm.push".into(),
            format!(
                r#"{{"receiver_phone":"{phone}","headers":{{"authorization":"{ref_token}"}}}}"#
            ),
        )],
    )));
    let denied = h.chat(&ctx, &masked, false).unwrap();
    let denied = String::from_utf8_lossy(&denied).into_owned();
    assert!(
        !denied.contains(CRED_REG_LABEL),
        "跨租户标签不得被恢复成可执行形态: {denied}"
    );
    assert!(
        denied.contains(&ref_token),
        "拒绝恢复时必须保留占位符: {denied}"
    );
    assert!(h.tool_executions().is_empty(), "代理始终不得本地执行");
}

#[test]
fn policy_json_drives_client_arg_restore() {
    // 从策略 JSON 装载入口打通：配置里的字段策略必须真正驱动客户端参数恢复。
    const POLICY: &str = r#"{
      "tools": {
        "crm.push": {
          "target_service": "crm",
          "fields": { "receiver_phone": "pii" }
        }
      }
    }"#;
    let mut h = Harness::new();
    h.policies = ldm_proxy::policy::parse_policy(POLICY).expect("策略应解析成功");

    let body = Harness::with_declared_tools(
        &std::fs::read("../../fixtures/requests/basic_pii.json").unwrap(),
    );
    let ctx = h.open_ctx("c-policy-a", &[], "policy-a-1");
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
            "policy-call".into(),
            "crm.push".into(),
            format!(r#"{{"receiver_phone":"{phone}"}}"#),
        )],
    )));
    let client = h.chat(&ctx, &body, false).unwrap();
    let got = String::from_utf8_lossy(&client).into_owned();
    assert!(
        got.contains(PHONE_A),
        "配置的策略应把占位符恢复成可执行参数: {got}"
    );
    assert!(
        h.tool_executions().is_empty(),
        "客户端为执行者时代理不得本地执行"
    );
    let up = h.upstream_requests();
    let last = String::from_utf8_lossy(&up[up.len() - 1].body).into_owned();
    assert!(!last.contains(PHONE_A), "上游请求不得出现明文: {last}");
}
