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
- 演示配置为**代理受控执行器**（`with_proxy_executor()`），请求体自带 `tools[]` Schema；
- 上游（mock-llm）实际收到的请求体只含 `[[MASK:PHONE:*]]` / `[[MASK:REF:*]]` 占位符；
- mock 流式返回切 4 字节的 tool-call 碎片 → 代理按 `index+id` 缓冲，**参数完整前不执行**；
- 执行器收到恢复后的真实手机号与注册凭据（`credential_ref` → 真值仅在该次调用局部）；
- 工具结果（含新电话）在回到模型前再次脱敏，第二轮请求体零原值；
- 代理为执行者时，下发给客户端的 tool-call delta 保持**占位符**形态（不得再给可执行参数，防双执行）；
- 客户端最终流/答复自动回填（非流式答复含明文；引用凭据显示 `cred/...` 标签而非密钥）。
- demo 内置断言：代理必须恰好执行 1 次；为 0 会直接失败，不会静默“演示成功”。
  注：SSE 模式下 tool-call delta 在客户端会先于后续轮次的文本答复发出（代理先完整发出缓冲的
  工具事件再进入下一轮），属预期时序。

## 2. 真实上游代理模式

```powershell
$env:LDM_MASTER = "<固定主密钥：决定 token 派生，轮换=全部 token 变化>"
$env:LDM_UPSTREAM_KEY = "<上游真实 API Key：仅注入鉴权头，不进检测链路>"
target\debug\localdatamask-proxy.exe serve --listen 127.0.0.1:8788 --upstream <host:port> [--trust-header x-session-id]
```

- 客户端把 OpenAI `base_url` 指向 `http://127.0.0.1:8788/v1`；
- Anthropic 客户端把 `ANTHROPIC_BASE_URL` 指向 `http://127.0.0.1:8788`（见 §2.3）；
- `--trust-header` 未配置时**一律请求级隔离**（安全默认）；配置后同一标头值+同租户跨请求共享会话状态与 Vault；
- 验收过的联调路径（仓库内可重放）：
  `python tools\mini_upstream.py 14430` + serve + POST，上游仅见占位符、响应回填（见实施报告 §E2E-serve）。

### 2.1 工具策略（客户端执行模式必配）

**不配置策略时，serve 一个工具参数都不会恢复**：客户端收到 `[[MASK:...]]` 占位符，拿去调业务接口必然失败。
必须在启动时显式声明「哪些字段允许恢复」。

`policies.json`：

```json
{
  "tools": {
    "crm.push": {
      "target_service": "crm",
      "fields": {
        "receiver_phone": "pii",
        "headers.authorization": "auth",
        "note": "forbidden"
      }
    }
  }
}
```

```powershell
target\debug\localdatamask-proxy.exe serve --listen 127.0.0.1:8788 --upstream <host:port> --tool-policy policies.json
# 或内联（与 --tool-policy 二选一，同时设置会 exit 2）
$env:LDM_TOOL_POLICY = '{"tools":{"crm.push":{"target_service":"crm","fields":{"receiver_phone":"pii"}}}}'
```

| 取值 | 语义 |
| --- | --- |
| `pii` | 普通敏感值恢复为明文（客户端必须持有真值才能调通业务接口） |
| `auth` | 只恢复成 `cred/...` 引用标签；需同时配置 `--credentials` 装载标签元数据，否则恢复失败（保留占位符 + 审计 `ToolRejected`） |
| `forbidden` | 出现占位符即拒绝执行。**未列出的字段默认就是它** |

- 配置非法（未知策略值、未知键、畸形 JSON、文件读不到）→ 启动即 `exit 2`，不静默降级；
- **含 `auth` 字段的工具必须声明 `target_service`**：缺少时启动即 `exit 2`
  （`tools.<name>.target_service: 含 auth 字段时必须声明目标服务`）。目标服务是受众校验的依据，
  缺失时无法证明这次调用要去哪，代理不会用凭据自身的目标代填；
- 未配置 → 启动打印明确警告，说明 tool_calls 参数不会恢复；
- 字段键是点路径，嵌套对象写成 `headers.authorization`；
- 实测（2026-11-27）：`--tool-policy` + 外部 OpenAI 客户端两轮工具闭环，客户端拿到
  `{"receiver_phone":"13800000002"}`，上游两轮请求零明文。

### 2.2 凭据标签（鉴权槽必配）

带 `headers.authorization` 这类鉴权槽的工具调用，光有策略不够：代理还要先校验「这个标签是否存在、
是否允许用于该工具 / 字段 / 目标服务」。这一步查的是凭据注册表，serve 默认是空的。

`credentials.json`（**只放标签，没有秘密**）：

```json
{
  "credentials": [
    {
      "label": "cred/local/crm",
      "tenant": "local",
      "audience": "crm",
      "target_service": "crm",
      "allowed_tools": ["crm.push"],
      "allowed_fields": ["headers.authorization"]
    }
  ]
}
```

```powershell
target\debug\localdatamask-proxy.exe serve ... --credentials credentials.json
# 或内联（二选一）
$env:LDM_CREDENTIALS = '{"credentials":[...]}'
```

- **配置里绝不能出现秘密**：`secret`、`secret_env`、`password`、`token` 或其他未知键 →
  启动 `exit 2`，错误信息指出 `credentials[0].secret` 这样的具体路径；
- `tenant` 必须与 serve 租户一致（当前固定 `local`），不一致启动即报错——否则配好了也只会被
  `cross-tenant` 拒绝；
- 客户端执行模式下，鉴权槽只下发 `cred/...` 引用标签：**真实密钥由客户端自己持有并按标签映射**，
  代理不解析秘密。执行器路径（代理托管执行）遇到仅标签凭据会返回 `no-secret-material`，不会返回空值；
- 未配置 `--credentials` 时，鉴权槽保持失败关闭：参数保留占位符 + 记一条 `ToolRejected` 审计。

### 2.3 Anthropic Messages 接入

`POST /v1/messages`，与 OpenAI 路径共用同一份工具策略（§2.1）与凭据标签（§2.2）。

| 项 | 要求 |
| --- | --- |
| 端点 | `http://127.0.0.1:8788`（Anthropic SDK 拼 `/v1/messages`） |
| 鉴权头 | 客户端发 `x-api-key`；代理转发上游时替换为 `LDM_UPSTREAM_KEY`（不带 `Bearer`） |
| 协议头 | `anthropic-version` 等客户端头原样透传 |
| 必填 | `max_tokens`；缺失或非数字返回 400，不注入默认值 |
| 工具 | `tools[].input_schema` 参与凭据闸门；`tool_use.input` 逐叶子脱敏/回填 |
| 流式 | 支持；工具参数按 `content_block` 的 `index` 缓冲，完成后合成 start / delta / stop |

- `system`、`content[].text`、`tool_result` 与 OpenAI 的文本路径同规则脱敏；
- 工具参数是对象而非字符串：脱敏与回填只改字符串/数值叶子，键序与未触碰字节不变；
- 鉴权槽仍只下发 `cred/...`；目标或受众不匹配时保留占位符并记 `ToolRejected`；
- 实测（2026-11-27）：非流式两轮与流式两轮均通过，上游零明文（见实施报告 §4.4）。

### 2.4 占位符不能跨请求复用（接入方须知）

占位符只在**生成它的那个请求**内有效。把 `[[MASK:PHONE:XXXXXXXX]]` 复制到下一次输入、
或让客户端把未回填成功的响应原文存进对话历史，都会让下一轮请求被拒：

```text
HTTP 422 Blocked
{"error":{"code":"vault_miss"}}
```

这是 `masking-core` 规格要求的行为（未知占位符不得静默交给执行器），不是故障。
但 422 对 OpenAI/Anthropic SDK 都是硬错误，重试无效，只能开新会话。

给使用者的三条：

- 不要手工复制粘贴占位符；要复测就重新输入真值。
- 选中转客户端时确认它把**回填后的响应**写进历史，而不是原始 SSE 文本。
- 一个会话里出现 `vault_miss` 后，该会话的后续请求都会失败，需要重开。

实测（2026-11-27）：真值输入 → 200 且回填成 `13800138000`；同一进程内用刚生成的占位符
再发一次 → 422 `vault_miss`。见 `tools/agent-interop/REVIEW-codebuddy-cli.md`。

## 3. CLI 工具箱

```powershell
Get-Content fixtures\requests\basic_pii.json | cargo run -q -p ldm-cli -- mask       # 仅脱敏
cargo run -q -p ldm-cli -- roundtrip --file fixtures\requests\basic_pii.json          # 往返
```

### 3.1 评测运行器（ldm-eval）

```powershell
cargo run -p ldm-eval -- --dataset <数据集目录> --report <报告.md> --json <报告.json> `
    [--min-precision 0.90] [--min-recall 0.90] [--allow-private --audit-log <仓库外路径>]
```

只测「归一化 → 规则 → 实体跨度」，不测替换、回填或工具执行。公开合成冒烟集在
`tools/eval/`（`cargo run -p ldm-eval -- --dataset tools/eval`，但见下方状态说明）。

退出码：`0` 达标；`1` 任一有金标的受支持类型或受支持 micro 合计低于底线；`2` 数据、
IO、检测执行、跨度映射或私有准入错误。

**两套指标口径**（同时报告，互不替代）：

1. 受支持类型质量：`PHONE / IDCARD / BANKCARD / EMAIL / CRED / SECRET / MRN / VISIT_NO`
   逐类型 P/R/F1 + 受支持 micro 合计；未支持金标不进入该分母。
2. 全类型检测覆盖率：`全部类型 TP / 全部金标实体数`，未支持类型（`NAME / DIAG /
   IP / USERNAME`）仍进入分母。未支持跨度上的受支持预测计入该类型
   FP，分类 `fp-unsupported-overlap`。

**数据来源**：`public_synthetic` 只允许在 `tools/eval/` 这类公开位置、全部值符合合成约定、
且有通过的人工复核记录时加载；`private_gold` 要求数据、复核记录与 `--audit-log` 都在
规范化后的仓库目录之外，并显式传 `--allow-private`。私有集不套用公开合成约定，但结构、
偏移与报告去原文检查照旧。

**合成集边界**：结果不得单独作为真实中文能力、医疗业务能力、L3 去留或生产上线承诺的依据；
诊断覆盖不等于诊断脱敏策略。

**数据集状态**：`tools/eval/dataset.json` 的 `review_status` 为 `reviewed`，复核记录见
`tools/eval/review.json`。该记录是**机械复核**（主会话执行：跨度边界、合成约定、分布、可复现性），
**不是医疗业务域的人工复核**；报告首行始终打印「合成集不得作为业务能力结论」。

`docs/eval-smoke-report.md` 由 `cargo run -p ldm-eval -- --dataset tools/eval` 直接生成。
重新运行 `gen_smoke.py` 会把复核状态打回 `pending`，必须重新复核后才能载入。

## 4. 首发能力边界（必须知悉）

| 承诺 | 限制 |
| --- | --- |
| L0 强格式检测（手机/证件/卡/邮箱/凭据） | 不含 NER/L2+；中文能力验收必须等私有金标准（见 evaluation 模板） |
| **键名上下文规则（v3 检测器）** | 清单随 `DETECTOR_VERSION = 3` 固定、**不可运行时配置或关闭**：中文标签 `密码/口令/密钥/秘钥/私钥/令牌`、`病历号/病案号/门诊号/住院号`、`就诊号/就诊编号/挂号号`；英文键名 `password/passwd/pwd/passphrase/secret/clientsecret/apikey/accesskey/secretkey/privatekey/token/accesstoken/refreshtoken/authtoken/bearer/authorization/credential/credentials`、`mrn/medicalrecordnumber/patientid`、`visitno/visitid/visitnumber/encounterid`。识别 `"key": "value"`、`"key": number`、`label=value`、`label: value` 与中文黏连（`口令xxx`）四种形态，整值遮蔽、标签与分隔符原样保留 |
| **`SECRET` 不可恢复** | 键名规则产出的 `SECRET` 实体在 vault **只存不可逆摘要、不存原值**：任何恢复入口（文本回填、工具字段、客户端参数、快照导出）请求解析都返回 `credential_policy_denied: keyed-secret-sealed`，与 `vault_miss` 可区分；`--tool-policy` 与 `deny_secrets` 设置都改变不了这一点。需要把秘密交给下游时，正确做法是注册凭据并用 `cred/<tenant>/<name>` 引用（§2.2），不要让模型搬运明文 |
| **`MRN` / `VISIT_NO` 按字段策略恢复** | 病历号/就诊号归普通敏感值类：目标工具必须在 `--tool-policy` 里为该字段声明 `pii` 才会恢复原值执行；未声明的字段携带 `[[MASK:MRN:...]]` / `[[MASK:VISIT_NO:...]]` 时整次调用被拒（失败关闭） |
| **工具定义含明文秘密 = 配置错误** | 工具定义（长期随请求发送）中出现键名命中的明文秘密（如 `"password": "hunter2"`、`password=hunter2`）或高置信度凭据时，请求以 `config_safety_error` 拒绝、不转发、审计记阻断；Schema 只声明字段名（`properties.password.type`）不受影响 |
| **Anthropic `tool_use.input` 对象成员（v3）** | 键与值是分离的 JSON 节点，成员键作为上下文参与键名判定：`{"password":"hunter2"}` 整值遮蔽、键与其余字节不变；键本身不是数据，不被遮蔽也不进审计。**SSE 流式路径不覆盖**：参数是 `partial_json` 增量，键上下文在拼接完成前不可判定。`tool_result.content` 为对象属不合规形状，按防御性覆盖同样处理（不得成为漏检通道） |
| **值形态让渡（裁定，已入规格）** | 键名容器决定遮蔽跨度；当值本身整体匹配高置信度凭据形态（`sk-`/`ghp_`/`AKIA`/JWT/PEM）时类型判 `CRED`（可走凭据引用），否则按容器类型（`SECRET`/`MRN`/`VISIT_NO`）。`仓库令牌ghp_...` 因此是 CRED 而非 SECRET |
| 无标头模式省算力？ | **不省**：每请求独立检测全量文本；只承诺固定 L0 配置的**输出稳定**（同值同 token） |
| 缓存复用 | 仅 content-block 精确内容身份命中；常规升级保留旧块，**安全修复升级强制重扫/阻断**；跨越安全修复版本（v1→v2 键名文本规则、v2→v3 对象成员形态）的旧记录在**常规模式下同样强制重扫**（旧结果含漏检明文，不复用）。结构化对象成员的复用身份含成员键：`{"password":"x"}` 与 `{"note":"x"}` 不共享记录 |
| `credential_ref` | 需受控执行器配合；未改造的第三方工具不保证理解；本 release 只有 mock 执行器证明语义；serve 可用 `--credentials` 装载**仅标签**凭据（无秘密，见 §2.2） |
| 工具参数 | 完整前不执行；恢复后必须过 JSON Schema；未知 token/非白名单字段 = 拒绝 |
| **唯一执行者** | 默认 `ToolExecutor::Client`：代理只恢复参数并下发，**零本地执行**。需要代理执行时必须显式 `with_proxy_executor()`，且请求须声明该工具 Schema |
| **客户端执行出口** | 非流式与 SSE 同源：参数按字段策略恢复为可执行形态；鉴权槽只给 `cred/...` 引用标签，真实秘密永不出代理进程。serve 形态必须先配 `--tool-policy`（见 §2.1），否则参数保持占位符 |
| **缺 Schema** | 代理执行分支失败关闭：`invalid_tool_json`，零工具副作用（不猜、不放行） |
| **上游错误体** | 在公共引擎边界清理：已知原值换回占位符、残余再脱敏，无法清理则折叠为 `upstream_error` |
| **压缩信号** | 推进前缀代次**并实际移除**旧代次复用记录；vault 与 token 映射保留，压缩后回填仍可用 |
| **凭据目标** | `target_service` 必填；目标与 `audience` 双重校验，`None` 不得绕过 |
| **协议** | 支持 OpenAI Chat Completions 与 Anthropic Messages（非流式 + SSE）；OpenAI Responses、Gemini、Bedrock 未支持 |
| 网络层 | serve 为本机验收形态（std 单线程/收集式流转发，无 TLS）；生产网关属后续 change |

## 4.1 执行者怎么选（唯一执行者契约）

一个 `tool_call` **只能**由一方执行。选错的后果是业务副作用重复或参数不可用。

| 场景 | 配置 | 代理行为 | 客户端行为 |
| --- | --- | --- | --- |
| Agent 自己执行工具（常见） | 默认（`Client`） | 恢复参数、下发，**不执行** | 按收到的可执行参数执行 |
| 代理托管执行（受控执行器） | `PipelineConfig::routine(t).with_proxy_executor()` | 校验 Schema 并执行，结果脱敏回灌 | 只收到最终答复 |

代理执行的前置条件：请求 `tools[]` 里必须声明该工具的 `parameters`。未声明即失败关闭，
这是 8.5 的契约——代理没有校验依据时不得执行。

**安全前提（首发确认口径，2026-11-27）**：客户端执行模式会把普通 PII 以明文放进下发的工具参数，
这是设计使然——客户端必须持有真值才能调通业务接口。因此该模式假设**客户端运行在本机可信进程**；
云端托管的第三方客户端、浏览器插件类接入不适用，须改用代理执行模式。凭据不走这条通道：
`AuthSlot` 字段只下发 `cred/...` 引用标签，客户端需自行实现标签换真值。

## 5. 未包含（首发 Non-Goals，须另开 change）

OpenAI Responses API、Gemini / Bedrock codec、独立 MCP 中间件、Redis/持久化 vault、NER、FedPII（合规闸门未通过，保持受阻）。
