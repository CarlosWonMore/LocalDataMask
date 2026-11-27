//! ldm-proxy — 脱敏管线编排：会话解析、上行请求脱敏、下行流式回填、
//! 工具调用缓冲/执行/结果再脱敏的多轮循环，以及进程内凭据注册表。
//!
//! 上游传输与工具执行均为 trait 注入（mock 可在无网络进程内驱动全链路）。
//! 依赖方向严格单向：本 crate 组合 core / detector-rules / store-memory / codec-openai。

pub mod credential_file;
pub mod credentials;
pub mod http;
pub mod pipeline;
pub mod policy;
pub mod route;
pub mod schema;
pub mod tools;
pub mod upstream;

pub use credentials::{
    Credential, CredentialRef, CredentialRegistry, ExecContext, ExecutionAdapter, RegistryHook,
};
pub use http::{
    bind, read_request, serve, write_response, write_sse_chunks, HttpRequest, HttpUpstream,
};
pub use pipeline::{Engine, PipelineConfig, RequestCtx, CURRENT_VERSIONS};
pub use tools::{
    append_messages, ChatIo, ChatOutcome, CompletedCall, FieldPolicy, ResponseOutcome, Snapshot,
    StreamTransformer, TextRestore, ToolPolicy,
};
pub use upstream::{ExecFail, ToolRuntime, TransportAuth, Upstream, UpstreamOutcome};
