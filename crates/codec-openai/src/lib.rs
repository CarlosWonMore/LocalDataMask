//! ldm-codec — OpenAI Chat Completions 请求/响应、SSE 与 JSON 字符串转义。
//!
//! 解码时保留每个内容块的 raw span 与转义映射；编码只做字节级补丁，
//! 保证 key 顺序、空白、Unicode 与未触碰字节逐字不变（tasks 3.1）。

pub mod anthropic;
pub mod json_span;
pub mod openai;
pub mod protocol;
pub mod sse;

pub use json_span::{apply_patches, escape_json, parse, RawPatch};
pub use openai::{
    credentials_scan_blocks, ensure_request_shape, finish_reasons, request_blocks,
    response_text_blocks, tool_calls_nodes, tool_definition_strings, WireBlock,
};
pub use protocol::*;
pub use sse::{rewrite_payload, SseAssembler, SseEvent};
