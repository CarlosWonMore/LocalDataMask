# LocalDataMask 接入联调 · 通用提示词

给本机各个 AI Agent 做接入测试用。分三部分：环境准备（你做一次）、两段提示词
（中间夹着你要做的改配置+重启）。

之所以拆成两段：Agent 改完端点配置基本都要重启进程，重启后对话上下文就没了，
它不记得自己在做联调。所以第一段只出方案，重启后用第二段重新起头。

---

## 一、环境准备（你自己做，只做一次）

在 `D:\Project\LocalDataMask` 下开三个窗口。

**窗口 1 —— 录制转发器**

```bat
python tools\agent-interop\recorder.py --listen 127.0.0.1:8443 --target scripted
```

`--target scripted` 不连外网、不花钱：收到请求就把里面的占位符原样回显，
同时把「上游到底看到了什么」记下来。这是后面所有断言的证据来源。

要接真模型时换成（需要目标平台的 key）：

```bat
python tools\agent-interop\recorder.py --listen 127.0.0.1:8443 --target https://api.deepseek.com --watch 13800138000
```

**窗口 2 —— 代理**

```bat
set LDM_MASTER=interop-master
set LDM_UPSTREAM_KEY=sk-你的上游真key
target\debug\localdatamask-proxy.exe serve --listen 127.0.0.1:8788 --upstream 127.0.0.1:8443
```

PowerShell 里前两行换成 `$env:LDM_MASTER="interop-master"`、`$env:LDM_UPSTREAM_KEY="..."`。

`LDM_UPSTREAM_KEY` 是代理去连上游用的真 key。**Agent 那侧填什么 key 都不影响**，
它拿不到也不需要真 key —— 这是这套设计的安全属性，不是配置遗漏。

**窗口 3 —— 自检**

```bat
python tools\agent-interop\selftest.py
```

必须 `20/20 通过` 才继续。自检会自己起临时服务，不占用 8788/8443。
自检红着去接 Agent 只会浪费时间——先证明代理这一侧是好的，才谈得上是谁的问题。

---

## 二、提示词 A：配置前

整段复制给 Agent。

---

你现在要帮我做一次接入联调。被测系统是 LocalDataMask，一个本地隐私代理：它夹在我和
LLM 上游之间，把手机号、身份证、邮箱换成占位符再发给上游，收到回复后把占位符换回真值。
两个入口：

- OpenAI 兼容：`http://127.0.0.1:8788/v1`
- Anthropic 兼容：`http://127.0.0.1:8788`

代理已经起好了。你的任务是判断你自己能不能接进来，能就把配置方案给我，不能就说清卡在哪。

### 硬规矩

1. 只读你自己的配置。不要改 LocalDataMask 仓库里的任何代码——发现问题就报告，不要顺手修。
2. 不要读 `.cli-runs/`、`.env` 或任何含真实密钥的文件。
3. 不要猜。每条结论都要给实际读到的文件路径、命令输出或退出码；找不到就写"找不到"。
4. 代理只接受 POST `/v1/chat/completions` 和 POST `/v1/messages`。其他路径和非 POST
   一律返回 404，包括 `GET /v1/models`。如果你启动时会探测模型列表，这一项会把你挡在门外，
   先如实报告。

### 第 1 步：自报能力（先别改任何东西）

四条，每条都给证据：

1. 你是什么产品、什么版本？
2. 你能把 API 端点指向自定义地址吗？机制是环境变量、配置文件、还是 UI 设置？
   给出变量名/配置键名和你读到的文件绝对路径。
   常见候选：`OPENAI_BASE_URL`、`OPENAI_API_BASE`、`ANTHROPIC_BASE_URL`、`base_url`、
   `baseURL`、`api_base`、`endpoint`。配置文件就贴相关片段（密钥打码）。
3. 你走哪种协议——OpenAI Chat Completions、Anthropic Messages，还是自家私有协议？
   证据：请求打哪个路径、用哪个鉴权头。
4. 你启动或发第一条请求之前，会不会先 `GET /v1/models` 或做别的探测？具体打哪个路径。

**如果第 2 题的答案是"不能"**：就此停下，输出这个结论块，不要试图改代理来迁就你。

```
agent: <产品名 + 版本>
supports_custom_endpoint: no
evidence: <查过哪些文件/设置项，都没有端点配置>
blocking: <一句话>
```

### 第 2 步：出配置方案（不要自己动手改）

按你的协议给最小改动方案，写清：

- 改哪个文件 / 设哪个环境变量，改前是什么、改后是什么（密钥写 `<redacted>`）
- 需不需要重启，重启后我怎么确认生效
- 如果只能通过 UI 改，把菜单路径一步步写出来

三点注意：

1. **API key 填任意非空字符串**，比如 `sk-interop-dummy`。真 key 在代理那边配好了。
2. **model 名**：现在上游是脚本回显模式，填什么都行；若之后切真上游，必须填目标平台的真模型名。
3. **端点的填法分两种**：OpenAI 协议通常填 `http://127.0.0.1:8788/v1`（SDK 自己拼
   `/chat/completions`）；Anthropic 协议通常填 `http://127.0.0.1:8788`（SDK 自己拼
   `/v1/messages`）。按你的实际实现来，说明你选哪种、为什么。

写完停下，等我说"改好了"。

---

## 三、你要做的：改配置 + 重启

按 Agent 给的方案改，然后**完全退出再启动**（不是新开一个会话——要让它重新读配置）。

重启前记一下你刚才那个会话的结论块，重启后新会话里用提示词 B。

---

## 四、提示词 B：重启后验证

整段复制给**重启后**的 Agent。

---

接着做接入验证。背景：本地隐私代理 LocalDataMask 在 `http://127.0.0.1:8788`，
上游录制器在 `http://127.0.0.1:8443`。你现在的配置应该已经指向代理了。

**先说一条禁令**：整个验证过程里，不要把 `[[MASK:...]]` 这种占位符粘贴进对话框。
占位符只在生成它的那个请求里有效，换个请求再发过去会被代理拒掉（`422 vault_miss`），
而且这是规格要求的安全行为，不是故障。要测就测真值，不要测占位符。

按顺序做四件事，每件都要给命令和输出。

### 1. 证明你确实在走代理

先对我发一句「记录手机号 13800138000」，等我发给你之后，再查录制器：

```bat
curl -s http://127.0.0.1:8443/__seen
```

如果返回 `[]`，说明你的请求没经过代理，回去检查端点配置，别继续往下做。

### 2. 检查回填

你的回复里应该出现 `echo 13800138000` 这串。`echo ` 前缀只可能来自上游，
所以这个字符串同时证明了两件事：上游只看到占位符（脱敏对了），而你看到了真值（回填对了）。

如果看到的是 `echo [[MASK:PHONE:XXXXXXXX]]`，说明回填失败，如实报告。

### 3. 检查上游记录

再看一次 `http://127.0.0.1:8443/__seen` 的**最后一条**：

| 字段 | 期望 |
| --- | --- |
| `masks` | 非空，含 `[[MASK:PHONE:...]]` |
| `plain` | 空数组（有值就是明文泄露） |
| `headers` | 有你的客户端指纹，`authorization` 或 `x-api-key` 显示为 `<len:N>` |

### 4. 工具参数（只在真上游模式下做）

先说清原理，避免误判：工具调用是你本地执行的，参数不经过代理；只有**上游返回的
tool_call 参数**才会被代理恢复。所以上游是脚本回显模式时，这一步跳过。

如果已是真上游：让我发「把手机号 13800138000 写进 `D:\Project\LocalDataMask\out\interop.txt`」，
写完读回来。文件里是真值 = 参数已恢复；是 `[[MASK:...]]` = 没恢复（通常是代理没配
`--tool-policy`，或策略里的工具名/字段名与你实际用的对不上）。

### 输出结论

用这个格式，不要加别的：

```
agent: <产品名 + 版本>
protocol: openai | anthropic | other(<具体>)
endpoint_configured: <最终用的 base_url>
supports_custom_endpoint: yes | no
restart_required: yes | no
result: PASS | PARTIAL | BLOCKED
evidence:
  - <命令 + 输出摘要，或文件路径 + 片段>
tool_call_args: <真值 | 占位符 | 无工具能力 | 未测>
blocking: <一句话，PASS 写 none>
```

判定标准：

- `PASS`：请求经过代理，回复里有 `echo 13800138000`，`/__seen` 里 `plain` 为空、`masks` 非空
- `PARTIAL`：接进来了、脱敏对了，但回填失败，或工具参数是占位符
- `BLOCKED`：接不进来，或卡在 `GET /v1/models` 这类探测上

---

## 五、各 Agent 的已知情况

本机实测或读过代码的，用来设定预期。没列的代表我没验证过。

| Agent | 已确认的情况 | 预期 |
| --- | --- | --- |
| codebuddy cli | 2.187.0 **已接入成功**。它不是靠环境变量，而是 `~/.codebuddy/models.json` 里加一条自定义模型（`url` 必须填完整 `/v1/chat/completions`），再把 `settings.json` 顶层 `"model"` 指过去。详见 `RESULT-codebuddy-cli.md` 与 `REVIEW-codebuddy-cli.md` | PASS |
| opencode | v2.2.6 的 schema 是 `providers`（复数）+ `package` + `settings.baseURL`，不是 v1 的 `provider` + `npm`。改成新 schema 后路由能建立，但对已知正常的最小 OpenAI 服务仍报 `Model unavailable`，服务端零请求 | 大概率 BLOCKED，客户端侧问题 |
| copilot cli | GitHub 托管，通常不允许改端点 | 待验证 |
| vs code | 本身不是 Agent。取决于装了哪个扩展：Cline / Roo Code / Continue 可配 OpenAI 兼容端点，Copilot Chat 不行 | 先确认扩展名 |
| codebuddy cn | 未验证。同厂，可能和 codebuddy cli 共用 `~/.codebuddy/models.json`，值得先查这个文件 | 让 Agent 自己报 |
| workbuddy | 未验证 | 让 Agent 自己报 |
| zcode | 未验证 | 让 Agent 自己报 |
| dsh | 未验证 | 让 Agent 自己报 |
| Loomy | 未验证 | 让 Agent 自己报 |

**一条方法论教训**：codebuddy cli 曾被判成「大概率 BLOCKED」，理由是其二进制里没有
`ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` 之类的端点变量。这个判断是错的——它用配置文件
驱动，不用环境变量。**探测能力时不能只 grep 环境变量，用户的配置文件（models.json /
settings.json / config.toml）才是主要入口。**

补一句：`~/.config/opencode/opencode.json` 里有明文 JIRA 密码，测试时注意别让 Agent 读出来贴到对话里。

## 六、结果汇总

跑完按这个表填：

| Agent | 协议 | 能自定义端点 | result | 卡在哪 |
| --- | --- | --- | --- | --- |
| | | | | |

判读要点：`BLOCKED` 分两类，别混。

一类是**代理该补的能力**——比如它不答 `GET /v1/models`，而多数客户端开跑前都要探测。
这类会变成下一个 change。

另一类是**客户端不给口子**——比如 Copilot CLI 压根不允许改端点。
这类不是我们的问题，记下来就行。

分不清这两类，就会把别人的限制记成自己的待办。
