//! ldm-itest — 端到端验收测试宿主（任务组 1.3/6.x）。
//! 桥接层：把纯数据 mock 接到 ldm-proxy 的端口上；Harness 提供
//! “明文请求 -> 上游仅见占位符 -> 流式/非流式 -> 本地执行 -> 结果再脱敏 -> 最终答复”
//! 的完整闭环与断言原语。

pub mod glue;
pub mod harness;

#[cfg(test)]
mod acceptance;
#[cfg(test)]
mod anthropic;
#[cfg(test)]
mod data_governance;
#[cfg(test)]
mod e2e;
#[cfg(test)]
mod e2e_gap;
#[cfg(test)]
mod executor;
#[cfg(test)]
mod leak_scan;
#[cfg(test)]
mod matrix_check;
#[cfg(test)]
mod member_audit;
#[cfg(test)]
mod mutation;

pub use harness::Harness;
