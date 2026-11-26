//! 厂商无关端口（design.md §1 依赖方向：mock/* 只依赖 core）。
//!
//! 参数与结果以 **JSON 字符串/原始字节** 传输，core 不引入任何 JSON 库；
//! 结构化解释只发生在 proxy 与测试侧。

use std::fmt;

/// 上游传输结果。
pub enum UpstreamOutcome {
    /// 非流式完整 JSON body
    Json(Vec<u8>),
    /// SSE：已按网络粒度切片的字节块序列
    Chunks(Vec<Vec<u8>>),
    /// 非 2xx（401/429 等），body 原样（不含本侧秘密）
    Status { code: u16, body: Vec<u8> },
}

/// 上游请求传输端口（mock-llm 实现；生产由 HTTP 客户端实现）。
pub trait Upstream {
    /// 实现方必须完整记录收到的 body 与 headers 供测试断言。
    fn send(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        want_stream: bool,
    ) -> UpstreamOutcome;
}

/// 工具执行失败（已净化：只有机器码与安全消息）。
#[derive(Debug, Clone)]
pub struct ExecFail {
    pub code: String,
    pub safe_message: String,
}

impl fmt::Display for ExecFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.safe_message)
    }
}

/// 本地工具执行端口（mock-tools / mock-mcp 桥接实现）。
pub trait ToolRuntime {
    fn tool_exists(&self, name: &str) -> bool;
    /// args_json 为 proxy 已完成字段恢复与凭据注入后的最终参数（JSON 文本）。
    /// 返回结果 JSON 文本；实现方必须完整记录收到的 args_json 原文。
    fn execute(&mut self, name: &str, args_json: &str) -> Result<String, ExecFail>;
}

/// 传输凭据通道（与文本检测完全隔离）。
pub trait TransportAuth {
    fn header_for(&self, audience: &str) -> Option<(String, String)>;
}
