//! localdatamask-proxy — 本地 OpenAI 兼容脱敏代理。
//!
//! 用法：
//!   localdatamask-proxy serve --listen 127.0.0.1:8788 --upstream 127.0.0.1:4430
//!
//! 行为：接收 /v1/chat/completions（JSON），执行请求脱敏与响应回填；
//! 上游鉴权头来自 --upstream-key（受保护传输通道配置，仅入头、不入检测链路）。
//! 首发工具闭环在受控执行器（localdatamask-cli demo）中演示；
//! serve 模式不本地执行 tool_calls（无注册 runtime），但会按工具策略
//! （--tool-policy <file> 或 LDM_TOOL_POLICY 内联 JSON）把 masked 参数恢复成
//! 客户端可执行的形态后下发。未配置策略时不恢复，参数保持占位符。
//! 凭据只以标签形式装载（--credentials <file> 或 LDM_CREDENTIALS 内联 JSON），
//! 供客户端执行模式的鉴权槽校验；配置中出现任何秘密类字段即启动失败。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ldm_core::audit::VecAuditSink;
use ldm_proxy::credential_file::LabelSpec;
use ldm_proxy::credentials::CredentialRegistry;
use ldm_proxy::http::{self, HttpRequest};
use ldm_proxy::pipeline::{Engine, PipelineConfig};
use ldm_proxy::tools::{ChatIo, ToolPolicy};
use ldm_proxy::upstream::{ExecFail, ToolRuntime, TransportAuth};
use ldm_store::sessions::{HeaderValueKind, TrustedHeader, TrustedHeaderConfig};
use ldm_store::vault::{client_fingerprint, KeyRing};

/// serve 的固定租户：凭据标签必须与之一致，否则鉴权槽必然 cross-tenant 拒绝。
const SERVE_TENANT: &str = "local";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(sub) = args.get(1) else {
        usage();
        return;
    };
    match sub.as_str() {
        "serve" => run_serve(&args),
        "--help" | "help" => usage(),
        other => {
            eprintln!("未知子命令: {other}");
            usage();
            std::process::exit(2);
        }
    }
}

fn usage() {
    eprintln!("localdatamask-proxy <serve> [--listen 127.0.0.1:8788] [--upstream host:port] [--upstream-key sk-...] [--master-key-env LDM_MASTER] [--trust-header x-session-id] [--tool-policy <file>] [--credentials <file>]");
}

fn flag<'a>(args: &'a [String], name: &str, default: &'a str) -> &'a str {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .unwrap_or(default)
}

/// 返回 Some(值) 表示该 flag 出现过；值缺失时返回空串由调用方判错。
fn opt_flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .map(|i| args.get(i + 1).map(String::as_str).unwrap_or(""))
}

/// 装载工具策略：`--tool-policy <file>` 与 `LDM_TOOL_POLICY` 二选一。
/// 解析或读取失败一律 exit 2，不做静默降级。
fn load_tool_policies(args: &[String]) -> std::collections::HashMap<String, ToolPolicy> {
    let from_file = opt_flag(args, "--tool-policy");
    let from_env = std::env::var("LDM_TOOL_POLICY").ok();
    let from_env = from_env.as_deref().filter(|s| !s.trim().is_empty());

    let (text, source) = match (from_file, from_env) {
        (Some(_), Some(_)) => {
            eprintln!("错误: --tool-policy 与 LDM_TOOL_POLICY 同时设置，请只保留一个。");
            std::process::exit(2);
        }
        (Some(""), None) => {
            eprintln!("错误: --tool-policy 缺少文件路径。");
            std::process::exit(2);
        }
        (Some(path), None) => match std::fs::read_to_string(path) {
            Ok(t) => (t, "file"),
            Err(e) => {
                eprintln!("错误: 读取工具策略文件 {path} 失败: {e}");
                std::process::exit(2);
            }
        },
        (None, Some(inline)) => (inline.to_string(), "env"),
        (None, None) => {
            eprintln!(
                "警告: 未配置工具策略，客户端执行模式下的 tool_calls 参数将保持占位符、无法执行。用 --tool-policy <file> 或 LDM_TOOL_POLICY 配置。"
            );
            return std::collections::HashMap::new();
        }
    };

    match ldm_proxy::policy::parse_policy(&text) {
        Ok(policies) => {
            eprintln!(
                "已装载工具策略：{} 个工具（来源：{source}）",
                policies.len()
            );
            policies
        }
        Err(e) => {
            eprintln!("错误: 工具策略解析失败: {e}");
            std::process::exit(2);
        }
    }
}

/// 装载凭据标签：`--credentials <file>` 与 `LDM_CREDENTIALS`（内联 JSON）二选一。
/// 读取或解析失败一律 exit 2；未配置时静默返回（AuthSlot 保持既有失败关闭）。
fn load_credential_labels(args: &[String]) -> Vec<LabelSpec> {
    let from_file = opt_flag(args, "--credentials");
    let from_env = std::env::var("LDM_CREDENTIALS").ok();
    let from_env = from_env.as_deref().filter(|s| !s.trim().is_empty());

    let (text, source) = match (from_file, from_env) {
        (Some(_), Some(_)) => {
            eprintln!("错误: --credentials 与 LDM_CREDENTIALS 同时设置，请只保留一个。");
            std::process::exit(2);
        }
        (Some(""), None) => {
            eprintln!("错误: --credentials 缺少文件路径。");
            std::process::exit(2);
        }
        (Some(path), None) => match std::fs::read_to_string(path) {
            Ok(t) => (t, "file"),
            Err(e) => {
                eprintln!("错误: 读取凭据标签文件 {path} 失败: {e}");
                std::process::exit(2);
            }
        },
        (None, Some(inline)) => (inline.to_string(), "env"),
        (None, None) => return Vec::new(),
    };

    match ldm_proxy::credential_file::parse_credentials(&text) {
        Ok(labels) => {
            for spec in &labels {
                if spec.tenant != SERVE_TENANT {
                    eprintln!(
                        "错误: 凭据标签 {} 的租户 \"{}\" 与 serve 租户 \"{SERVE_TENANT}\" 不一致",
                        spec.label, spec.tenant
                    );
                    std::process::exit(2);
                }
            }
            eprintln!("已装载凭据标签：{} 个（来源：{source}）", labels.len());
            labels
        }
        Err(e) => {
            eprintln!("错误: 凭据标签解析失败: {e}");
            std::process::exit(2);
        }
    }
}

struct NoTools;
impl ToolRuntime for NoTools {
    fn tool_exists(&self, _name: &str) -> bool {
        false
    }
    fn execute(&mut self, name: &str, _args: &str) -> Result<String, ExecFail> {
        Err(ExecFail {
            code: "runtime_disabled".into(),
            safe_message: format!(
                "serve mode has no local tool runtime; {name} must be executed by the client"
            ),
        })
    }
}

/// 上游鉴权头：头名由协议决定（OpenAI `authorization` / Anthropic `x-api-key`）。
struct HeaderAuth {
    name: &'static str,
    value: Option<String>,
}
impl TransportAuth for HeaderAuth {
    fn header_for(&self, _audience: &str) -> Option<(String, String)> {
        self.value.clone().map(|v| (self.name.to_string(), v))
    }
}

fn run_serve(args: &[String]) {
    let listen = flag(args, "--listen", "127.0.0.1:8788").to_string();
    let upstream = flag(args, "--upstream", "127.0.0.1:4430").to_string();
    let key_env = flag(args, "--master-key-env", "LDM_MASTER").to_string();
    let upstream_key = std::env::var("LDM_UPSTREAM_KEY").ok();
    let trust = flag(args, "--trust-header", "").to_string();

    let master = std::env::var(&key_env).unwrap_or_else(|_| {
        eprintln!(
            "提示: 未设置环境变量 {key_env}，使用随机进程密钥（重启后 token 变化；生产请固定）。"
        );
        // 无随机源约束下的退化：进程级固定短语（仅本机 demo；正式配置必须注入）
        format!("localdatamask-fallback-master-{}", std::process::id())
    });

    let mut cfg = PipelineConfig::routine(SERVE_TENANT);
    if !trust.is_empty() {
        cfg.trusted_headers = TrustedHeaderConfig {
            headers: vec![TrustedHeader {
                name: trust.to_lowercase(),
                kind: HeaderValueKind::OpaqueSessionId,
            }],
            compaction_header: None,
        };
    }
    let engine = Engine::new(cfg, KeyRing::new(master.into_bytes()));
    let mut registry = CredentialRegistry::new();
    for spec in load_credential_labels(args) {
        registry.register_label_only(
            spec.label,
            spec.tenant,
            spec.audience,
            spec.allowed_tools,
            spec.allowed_fields,
            spec.target_service,
        );
    }
    let policies = load_tool_policies(args);

    let listener = match http::bind(&listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("绑定 {listen} 失败: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("localdatamask-proxy listening on http://{listen} -> upstream {upstream}");

    let running = Arc::new(AtomicBool::new(true));

    let engine = std::cell::RefCell::new(engine);
    let req_seq = std::cell::Cell::new(0u64);
    let r_wait = running.clone();
    http::serve(
        listener,
        running,
        move |req: HttpRequest, stream: &mut std::net::TcpStream| {
            if req.method != "POST" {
                let _ = http::write_response(
                    stream,
                    404,
                    "Not Found",
                    b"{\"error\":{\"code\":\"unknown_endpoint\"}}",
                );
                return;
            }
            let Some(protocol) = ldm_proxy::route::protocol_for_path(&req.path) else {
                let _ = http::write_response(
                    stream,
                    404,
                    "Not Found",
                    b"{\"error\":{\"code\":\"unknown_endpoint\"}}",
                );
                return;
            };
            let n = req_seq.get() + 1;
            req_seq.set(n);
            let want_stream = req.body.windows(14).any(|w| w == br#""stream": true"#)
                || req.body.windows(13).any(|w| w == br#""stream":true"#);
            // 阶段 2 只做 Anthropic 非流式；流式请求直接 400，不进入引擎。
            if let Some((status, body)) =
                ldm_proxy::route::streaming_not_supported(protocol, want_stream)
            {
                let _ = http::write_response(stream, status, "Bad Request", &body);
                return;
            }
            let auth_name = ldm_proxy::route::auth_header_name(protocol);
            let mut headers_lower: Vec<(String, String)> = req.headers.clone();
            headers_lower
                .iter_mut()
                .for_each(|(k, _)| *k = k.to_lowercase());
            let authed_client = headers_lower
                .iter()
                .find(|(k, _)| k == auth_name)
                .map(|(_, v)| {
                    client_fingerprint(&KeyRing::new(b"client-auth-domain-v1"), v.as_bytes())
                })
                .unwrap_or_else(|| "anonymous".to_string());
            let uuid = format!("http-{n}");
            let audit = VecAuditSink::new();
            let mut eng = engine.borrow_mut();
            let mut ctx = eng.open_request(&authed_client, &headers_lower, uuid.clone());
            ctx.protocol = protocol;
            // Anthropic 的 anthropic-version 等客户端头原样透传；鉴权头由协议决定，
            // 跳级/逐跳头不透传。OpenAI 路径保持既有行为（只发鉴权头）。
            let passthrough = if protocol == ldm_codec::protocol::Protocol::Anthropic {
                headers_lower
                    .iter()
                    .filter(|(k, _)| {
                        !matches!(
                            k.as_str(),
                            "authorization"
                                | "x-api-key"
                                | "host"
                                | "content-length"
                                | "content-type"
                                | "connection"
                        )
                    })
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let http_up = ldm_proxy::http::HttpUpstream {
                base: upstream.clone(),
                fallback_headers: passthrough,
            };
            let mut no_tools = NoTools;
            let auth = HeaderAuth {
                name: auth_name,
                value: match protocol {
                    ldm_codec::protocol::Protocol::OpenAi => {
                        upstream_key.as_ref().map(|k| format!("Bearer {k}"))
                    }
                    ldm_codec::protocol::Protocol::Anthropic => upstream_key.clone(),
                },
            };
            let creds = ldm_proxy::RegistryHook(&registry);
            let result = eng.chat(
                &ctx,
                &creds,
                &registry,
                &policies,
                &req.body,
                want_stream,
                &mut ChatIo {
                    upstream: &http_up,
                    runtime: &mut no_tools,
                    auth: &auth,
                },
                &audit,
            );
            let _ = uuid;
            match result {
                Ok(out) if want_stream => {
                    let chunks: Vec<Vec<u8>> = split_client(&out.client_bytes);
                    let _ = http::write_sse_chunks(stream, &chunks);
                }
                Ok(out) => {
                    // 非流式：代理完成回填的最终响应透传
                    let _ = http::write_response(stream, 200, "OK", &out.client_bytes);
                }
                Err(e) => {
                    let body = format!("{{\"error\":{{\"code\":\"{}\"}}}}", e.code());
                    let status = if matches!(e, ldm_core::error::MaskError::MalformedRequest { .. })
                    {
                        400
                    } else {
                        422
                    };
                    let _ = http::write_response(stream, status, "Blocked", body.as_bytes());
                }
            }
        },
    );
    // 主线程驻留：Ctrl+C/kill 终止；serve 内部线程负责 accept
    while r_wait.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

/// 把 chat 收集的客户端 SSE 字节流重新切成事件边界块。
fn split_client(bytes: &[u8]) -> Vec<Vec<u8>> {
    ldm_proxy::http::split_sse_events(bytes)
}
