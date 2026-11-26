//! localdatamask-cli — 本地脱敏工具箱。
//!
//!   localdatamask-cli mask     --file request.json   # 输出 masked 请求体
//!   localdatamask-cli roundtrip --file request.json  # mask -> 模拟回显 -> 回填往返
//!   localdatamask-cli demo                           # 进程内端到端闭环演示（含工具执行）
//!
//! demo 子命令使用脚本化 mock 上游，不访问网络；真实上游代理见 localdatamask-proxy serve。

use ldm_core::placeholder::find_placeholders;
use ldm_proxy::credentials::{CredentialRegistry, RegistryHook};
use ldm_proxy::pipeline::{Engine, PipelineConfig};
use ldm_store::vault::KeyRing;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(String::as_str).unwrap_or("help");
    let file = flag(&args, "--file");
    match sub {
        "mask" => run_mask(file),
        "roundtrip" => run_roundtrip(file),
        "demo" => {
            #[cfg(feature = "demo")]
            demo::run();
            #[cfg(not(feature = "demo"))]
            eprintln!("demo feature 未编译（--no-default-features 构建）；请使用 mask/roundtrip 或 localdatamask-proxy serve");
        }
        _ => usage(),
    }
}

fn usage() {
    eprintln!("用法: localdatamask-cli <mask|roundtrip|demo> [--file <path>]");
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn read_input(file: Option<String>) -> Vec<u8> {
    match file {
        Some(p) => std::fs::read(&p).unwrap_or_else(|e| {
            eprintln!("读取 {p} 失败: {e}");
            std::process::exit(2);
        }),
        None => {
            use std::io::Read;
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).expect("read stdin");
            buf
        }
    }
}

fn engine() -> Engine {
    let master =
        std::env::var("LDM_MASTER").unwrap_or_else(|_| "localdatamask-cli-dev-master".into());
    Engine::new(
        PipelineConfig::routine("cli"),
        KeyRing::new(master.into_bytes()),
    )
}

fn run_mask(file: Option<String>) {
    let body = read_input(file);
    let mut eng = engine();
    let ctx = eng.open_request("cli", &[], format!("cli-mask-{}", std::process::id()));
    let registry = CredentialRegistry::new();
    match eng.mask_request(
        &body,
        &ctx,
        &RegistryHook(&registry),
        &ldm_core::audit::VecAuditSink::new(),
    ) {
        Ok(masked) => {
            let n = masked.len();
            println!("{}", String::from_utf8_lossy(&masked));
            eprintln!("masked ok, {n} bytes");
        }
        Err(e) => {
            eprintln!("masked failed: {}", e.code());
            std::process::exit(1);
        }
    }
}

fn run_roundtrip(file: Option<String>) {
    let body = read_input(file);
    let mut eng = engine();
    let ctx = eng.open_request("cli", &[], "cli-rt".to_string());
    let registry = CredentialRegistry::new();
    let audit = ldm_core::audit::VecAuditSink::new();
    let masked = match eng.mask_request(&body, &ctx, &RegistryHook(&registry), &audit) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("mask failed: {}", e.code());
            std::process::exit(1);
        }
    };
    println!("--- masked (上游所见) ---");
    println!("{}", String::from_utf8_lossy(&masked));
    // 模拟模型把占位符原样引用回来 -> 回填给本地
    let text = String::from_utf8_lossy(&masked).into_owned();
    let tokens: Vec<String> = find_placeholders(&text)
        .into_iter()
        .map(|(s, e, _, _)| text[s..e].to_string())
        .collect();
    let echo = format!("模型回声：{}", tokens.join(" "));
    let snap = eng.snapshot(&ctx);
    let restore = ldm_proxy::TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    match ldm_store::engine::rehydrate(&echo, &restore) {
        Ok(out) => {
            println!("--- 回填(本地所得) ---");
            println!("{out}");
        }
        Err(e) => {
            eprintln!("回填失败(预期: 请求级映射已隔离/秘密拒绝): {}", e.code());
        }
    }
}

#[cfg(feature = "demo")]
mod demo {
    use ldm_core::placeholder::find_placeholders;
    use ldm_proxy::credentials::RegistryHook;
    use ldm_proxy::pipeline::{Engine, PipelineConfig};
    use ldm_proxy::schema;
    use ldm_proxy::tools::{ChatIo, FieldPolicy, ToolPolicy};
    use ldm_store::vault::KeyRing;
    use mock_llm::{MockLlm, Script, SplitPattern};
    use mock_tools::{MockToolRuntime, ToolBehavior};
    use std::collections::HashMap;
    use std::rc::Rc;

    pub fn run() {
        println!("== LocalDataMask 闭环演示（进程内 mock，无网络） ==");
        // 演示“代理受控执行器”闭环（唯一执行者=代理）；请求内声明了工具 Schema。
        let engine = Engine::new(
            PipelineConfig::routine("demo-tenant").with_proxy_executor(),
            KeyRing::new(b"demo-master"),
        );
        let mut engine = engine;

        // 受控注册凭据
        let mut registry = ldm_proxy::CredentialRegistry::new();
        registry.register(
            "cred/demo/crm",
            "demo-tenant",
            "crm",
            "sk-demo-secret-0123456789",
            vec!["crm.push".into()],
            vec!["headers.authorization".into()],
            "crm",
        );

        let mut phone_policy = HashMap::new();
        phone_policy.insert("receiver_phone".to_string(), FieldPolicy::RestorePii);
        phone_policy.insert("headers.authorization".to_string(), FieldPolicy::AuthSlot);
        let mut policies = HashMap::new();
        policies.insert(
            "crm.push".to_string(),
            ToolPolicy {
                fields: phone_policy,
                path_prefix: vec![],
                target_service: Some("crm".into()),
            },
        );

        let rt = MockToolRuntime::new().with_tool(
            "crm.push",
            ToolBehavior::Static(r#"{"ok":true,"txn":"TX-9527","phone":"13800000002"}"#.into()),
        );
        let llm = Rc::new(MockLlm::new(Vec::new()));

        // 请求必须声明工具 Schema：代理执行分支缺 Schema 即失败关闭（tasks 8.5）。
        let body = String::from(
            r#"{"model":"syn-mini","messages":[{"role":"user","content":"客户电话13800000002，请用配置好的密钥 crm 推送提醒，凭据 sk-demo-secret-0123456789"}],"tools":[{"type":"function","function":{"name":"crm.push","parameters":{"type":"object","properties":{"receiver_phone":{"type":["integer","string"]},"headers":{"type":"object"}}}}}]}"#,
        )
        .into_bytes();

        // 第一轮：脱敏
        let ctx = engine.open_request("demo-client", &[], "demo-1".to_string());
        let audit = ldm_core::audit::VecAuditSink::new();
        let masked = match engine.mask_request(&body, &ctx, &RegistryHook(&registry), &audit) {
            Ok(m) => m,
            Err(e) => {
                println!("[阻断] {}", e.code());
                return;
            }
        };
        let masked_text = String::from_utf8_lossy(&masked).into_owned();
        let toks: Vec<String> = find_placeholders(&masked_text)
            .into_iter()
            .map(|(s, e, _, _)| masked_text[s..e].to_string())
            .collect();
        println!("[1] 上游可见体（占位符 {toks:?}）:\n{masked_text}");
        assert!(!masked_text.contains("13800000002") && !masked_text.contains("sk-demo-secret"));

        // 第二轮：mock 上游流式返回 tool call（参数任意切分）
        let args = format!(
            r#"{{"receiver_phone":"{}","headers":{{"authorization":"{}"}}}}"#,
            toks.first().unwrap(),
            toks.iter().find(|t| t.contains("REF")).unwrap()
        );
        let mut parts = Vec::new();
        let mut cur = String::new();
        for c in args.chars() {
            cur.push(c);
            if cur.len() >= 9 {
                parts.push(cur.clone());
                cur.clear();
            }
        }
        if !cur.is_empty() {
            parts.push(cur);
        }
        let mut frags = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            frags.push((
                0u32,
                if i == 0 {
                    "call_demo".to_string()
                } else {
                    String::new()
                },
                if i == 0 {
                    "crm.push".to_string()
                } else {
                    String::new()
                },
                p.clone(),
            ));
        }
        let events = mock_llm::MockLlm::stream_tool_events(&frags);
        llm.push_script(Script::Stream {
            events,
            split: SplitPattern::Every(4),
        });
        let final_tok = toks.first().cloned().unwrap();
        llm.push_script(Script::Json(MockLlm::text_response(
            "syn-mini",
            &format!("已发送提醒（收件 {final_tok}，交易号含电话回执）"),
        )));

        let mut bridge_rt = RuntimeAdapter(Rc::new(std::cell::RefCell::new(rt)));
        let bridge = LlmBridgeUp(llm.clone());
        struct DemoAuth;
        impl ldm_core::ports::TransportAuth for DemoAuth {
            fn header_for(&self, _a: &str) -> Option<(String, String)> {
                Some((
                    "authorization".into(),
                    "Bearer sk-upstream-transport-only".into(),
                ))
            }
        }
        let outcome = engine
            .chat(
                &ctx,
                &RegistryHook(&registry),
                &registry,
                &policies,
                &body,
                true,
                &mut ChatIo {
                    upstream: &bridge,
                    runtime: &mut bridge_rt,
                    auth: &DemoAuth,
                },
                &audit,
            )
            .expect("chat 闭环失败");
        println!(
            "[2] 上游收到 {} 轮请求，执行器实际执行 {} 次",
            outcome.turns, outcome.executions
        );
        let execs = bridge_rt.0.borrow().executions().to_vec();
        // 唯一执行者=代理：必须真的执行了一次，否则本次演示不成立（不得静默通过）。
        assert_eq!(
            execs.len(),
            1,
            "代理执行模式应恰好执行 1 次，实际 {} 次（检查 Schema 声明与工具策略）",
            execs.len()
        );
        for e in execs.iter() {
            println!("[3] 执行器收到真实参数: {}", e.args_json);
            assert!(
                e.args_json.contains("13800000002") && e.args_json.contains("sk-demo-secret"),
                "执行参数应含恢复后的真实值"
            );
        }
        let client_text = String::from_utf8_lossy(&outcome.client_bytes).into_owned();
        println!("[4] 客户端最终收到:\n{client_text}");
        // 所有上游轮次（含第一轮）都不含原值
        for req in llm.requests().iter() {
            let t = String::from_utf8_lossy(&req.body).into_owned();
            assert!(!t.contains("13800000002"), "工具结果再脱敏失败: {t}");
        }
        let _ = schema::validate(
            &serde_json::json!({}),
            &serde_json::json!({"type":"object"}),
            "$",
        );
        println!(
            "[5] 审计事件 {} 条（示例类别: {:?}）",
            outcome.turns,
            audit
                .snapshot()
                .iter()
                .take(5)
                .map(|e| format!("{:?}", e.action))
                .collect::<Vec<_>>()
        );
        println!("== 演示完成：上游仅见占位符，本地执行成功，结果再脱敏，客户端得到明文 ==");

        struct LlmBridgeUp(Rc<MockLlm>);
        impl ldm_core::ports::Upstream for LlmBridgeUp {
            fn send(
                &self,
                path: &str,
                headers: &[(String, String)],
                body: &[u8],
                want_stream: bool,
            ) -> ldm_core::ports::UpstreamOutcome {
                self.0.send(path, headers, body, want_stream)
            }
        }
        struct RuntimeAdapter(Rc<std::cell::RefCell<MockToolRuntime>>);
        impl ldm_core::ports::ToolRuntime for RuntimeAdapter {
            fn tool_exists(&self, name: &str) -> bool {
                self.0.borrow().tool_exists(name)
            }
            fn execute(
                &mut self,
                name: &str,
                args: &str,
            ) -> Result<String, ldm_core::ports::ExecFail> {
                self.0.borrow_mut().execute(name, args)
            }
        }
    }
}
