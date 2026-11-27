//! serve 入口的协议路由判定（阶段 2）。
//!
//! 纯函数集中在这里，便于对 `/v1/messages` 路由做单测；
//! HTTP 层只负责调用，不重复判定逻辑。

use ldm_codec::protocol::Protocol;

/// 路径 -> 线上协议；未支持的路径返回 `None`（serve 映射 404）。
pub fn protocol_for_path(path: &str) -> Option<Protocol> {
    match path {
        "/v1/chat/completions" => Some(Protocol::OpenAi),
        "/v1/messages" => Some(Protocol::Anthropic),
        _ => None,
    }
}

/// 入站鉴权头名：Anthropic 用 `x-api-key`，OpenAI 用 `authorization`。
pub fn auth_header_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::OpenAi => "authorization",
        Protocol::Anthropic => "x-api-key",
    }
}
