# LocalDataMask

面向 AI Agent 的**本地可逆数据脱敏内核**。它坐在 Agent 与模型之间：把敏感信息换成可还原的
占位符发给上游，在答复回到客户端之前原样还原。全程不上传原文，且不破坏上游的前缀缓存。

## 它解决什么

接入云端模型时，敏感数据（手机号、身份证、银行卡、病历号、密码）会随提示词一起上传。
常见的两种做法都不好用：改提示词靠模型自觉，不可靠；本地跑大模型，成本与效果都退步。

LocalDataMask 走第三条路——**在传输层做确定性替换**：

```
客户端                LocalDataMask                 上游模型
  │  原始请求            │                            │
  ├──────────────────────>│  脱敏：13800138000         │
  │                       │      → [[MASK:PHONE:XXX]]  │
  │                       ├───────────────────────────>│  只见占位符
  │                       │<───────────────────────────┤
  │  还原：占位符→真值    │                            │
  │<──────────────────────┤                            │
```

## 核心性质

| 性质 | 含义 |
| --- | --- |
| **确定性** | 同值同作用域永远得到同一占位符，上游前缀缓存照常命中 |
| **可逆** | 占位符只在生成它的请求内有效，回填后客户端拿到原文 |
| **失败关闭** | 检测或脱敏链路异常时拒绝发送，而不是把原文转发出去 |
| **秘密不落盘** | 密码类只存不可逆摘要，任何恢复入口一律拒绝 |

## 快速开始

```bash
# Windows 工具链引导（也可直接用已安装的 cargo）
. .\rt.ps1

cargo build --workspace
cargo test --workspace            # 247 passed
cargo run -p ldm-cli -- demo       # 进程内闭环演示（无网络）
```

代理模式：

```bash
cargo run -p ldm-proxy --bin localdatamask-proxy -- serve \
  --listen 127.0.0.1:8788 --upstream <your-upstream>:<port>
```

支持的协议：OpenAI Chat Completions（`/v1/chat/completions`）与 Anthropic Messages
（`/v1/messages`，非流式 + SSE）。

## 文档

| 文档 | 内容 |
| --- | --- |
| [GLOSSARY.md](GLOSSARY.md) | 术语表：前缀区、增量区、抢救、防腐层等 |
| [docs/usage.md](docs/usage.md) | 使用说明、工具策略、凭据标签、能力边界 |
| [docs/implementation-report.md](docs/implementation-report.md) | 实施记录：关键决策、已知限制、变异负对照 |
| [docs/traceability.md](docs/traceability.md) | 需求 → 测试追踪矩阵（142 场景） |
| [openspec/specs/](openspec/specs/) | 行为规格（7 个能力，唯一真相源） |
| [docs/adr/](docs/adr/) | 架构决策记录 |

## 设计基线

行为与验收以 `openspec/specs/` 为准（[OpenSpec](https://github.com/Fission-AI/OpenSpec) 工作流：
提案 → 规格 → 设计 → 任务 → 实现 → 归档）。架构遵循五端口防腐层，内核不认识任何厂商的
JSON 结构，协议适配全部隔离在 codec 层。

## 项目状态

早期实现（v0.1.0）。安全边界与已知限制在 [docs/implementation-report.md](docs/implementation-report.md)
中逐条列出，接入前请先读该文末尾的「未实现非目标与已知限制」。

## 许可证

[MIT](LICENSE)。

`.workbuddy/skills/` 下的技能内容来自 [obra/superpowers](https://github.com/obra/superpowers)
（MIT，上游 commit 与授权见该目录内 `SUPERPOWERS-LICENSE` 与 `superpowers-source.json`）。
