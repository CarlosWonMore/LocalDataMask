# LocalDataMask 首发使用边界与 mock 演示说明

> 对应 change `establish-core-privacy-contracts` 任务 6.4。本文档所有命令按步骤可复现。

## 0. 环境（Windows）

```powershell
. .\rt.ps1            # 注入 D:\DevelopEnvironment\Rust 工具链（不落系统盘）
cargo build           # 全 workspace（首次需网络，走 rsproxy 镜像）
```

## 1. 进程内闭环演示（推荐先跑这个）

```powershell
cargo run -p ldm-cli -- demo
```

演示内容（无网络、无真实密钥）：
- 上游（mock-llm）实际收到的请求体只含 `[[MASK:PHONE:*]]` / `[[MASK:REF:*]]` 占位符；
- mock 流式返回切 4 字节的 tool-call 碎片 → 代理按 `index+id` 缓冲，**参数完整前不执行**；
- 执行器收到恢复后的真实手机号与注册凭据（`credential_ref` → 真值仅在该次调用局部）；
- 工具结果（含新电话）在回到模型前再次脱敏，第二轮请求体零原值；
- 客户端最终流/答复自动回填（非流式答复含明文；引用凭据显示 `cred/...` 标签而非密钥）。
  注：SSE 模式下 tool-call delta 在客户端会先于后续轮次的文本答复发出（代理先完整发出缓冲的
  工具事件再进入下一轮），属预期时序。

## 2. 真实上游代理模式

```powershell
$env:LDM_MASTER = "<固定主密钥：决定 token 派生，轮换=全部 token 变化>"
$env:LDM_UPSTREAM_KEY = "<上游真实 API Key：仅注入鉴权头，不进检测链路>"
target\debug\localdatamask-proxy.exe serve --listen 127.0.0.1:8788 --upstream <host:port> [--trust-header x-session-id]
```

- 客户端把 OpenAI `base_url` 指向 `http://127.0.0.1:8788/v1`；
- `--trust-header` 未配置时**一律请求级隔离**（安全默认）；配置后同一标头值+同租户跨请求共享会话状态与 Vault；
- 验收过的联调路径（仓库内可重放）：
  `python tools\mini_upstream.py 14430` + serve + POST，上游仅见占位符、响应回填（见实施报告 §E2E-serve）。

## 3. CLI 工具箱

```powershell
Get-Content fixtures\requests\basic_pii.json | cargo run -q -p ldm-cli -- mask       # 仅脱敏
cargo run -q -p ldm-cli -- roundtrip --file fixtures\requests\basic_pii.json          # 往返
```

## 4. 首发能力边界（必须知悉）

| 承诺 | 限制 |
| --- | --- |
| L0 强格式检测（手机/证件/卡/邮箱/凭据） | 不含 NER/L2+；中文能力验收必须等私有金标准（见 evaluation 模板） |
| 无标头模式省算力？ | **不省**：每请求独立检测全量文本；只承诺固定 L0 配置的**输出稳定**（同值同 token） |
| 缓存复用 | 仅 content-block 精确内容身份命中；常规升级保留旧块，**安全修复升级强制重扫/阻断** |
| `credential_ref` | 需受控执行器配合；未改造的第三方工具不保证理解；本 release 只有 mock 执行器证明语义 |
| 工具参数 | 完整前不执行；恢复后必须过 JSON Schema；未知 token/非白名单字段 = 拒绝 |
| 网络层 | serve 为本机验收形态（std 单线程/收集式流转发，无 TLS）；生产网关属后续 change |

## 5. 未包含（首发 Non-Goals，须另开 change）

OpenAI Responses API、Anthropic codec、独立 MCP 中间件、Redis/持久化 vault、NER、FedPII（合规闸门未通过，保持受阻）。
