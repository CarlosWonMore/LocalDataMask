//! ldm-proxy 传输/执行端口的本地别名——正式定义位于 ldm-core::ports
//! （mock/* 只依赖 core，端口在 core 才能保持设计 §1 的单向依赖）。

pub use ldm_core::ports::{ExecFail, ToolRuntime, TransportAuth, Upstream, UpstreamOutcome};
