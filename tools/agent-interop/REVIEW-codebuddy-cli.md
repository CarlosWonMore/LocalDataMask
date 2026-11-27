# 复核：RESULT-codebuddy-cli.md

- 复核日期：2026-11-27
- 复核方式：读原始 `/__seen` 记录 + 用相同请求结构做对照实验（不采信报告自述）
- 复核结论：**接入成立，PASS 仍成立，但报告里「回填正确」那条证据引用错了。**
  报告把一次 `vault_miss` 的结果写成了「真值（不是占位符）」。

---

## 1. 我核对了什么

原始记录来自操作方当时开着的 recorder（8443）与 serve（8788），复核时未重启、未清空。

| 核对项 | 报告说法 | 实测 | 判定 |
| --- | --- | --- | --- |
| 主对话请求确实到达上游 | entry 14，135483 bytes | `main[2]` t=18:07:00，140759 bytes，body 含 `You are CodeBuddy Code` | 成立（字节数有出入，非实质问题） |
| 上游只见占位符 | `masks` 含 `[[MASK:PHONE:32RIMP3F]]` | `masks=['[[MASK:PHONE:32RIMP3F]]']`，body 里 `<user_query>记录手机号 [[MASK:PHONE:32RIMP3F]]</user_query>` | 成立 |
| 上游零明文 | `plain=[]` | `plain=[]`，且 body 中 `"13800138000" in body == False` | 成立 |
| 鉴权头 | `<len:32>` | `authorization=<len:32>`、`content-type` | 成立 |
| 自定义模型走通 | model=interop-echo | `model: interop-echo`，`stream: true`，`stream_options.include_usage: true`，30 个 tools | 成立 |
| **回填正确** | 「你看到的回复是 `echo [[MASK:PHONE:32RIMP3F]]`（真值，不是占位符）」 | **`echo [[MASK:PHONE:32RIMP3F]]` 里是占位符，不是真值** | **不成立** |

## 2. 那条证据为什么是错的

报告引用的字符串是 `echo [[MASK:PHONE:32RIMP3F]]`，它字面上就是占位符。
括号里写「真值，不是占位符」，和引用的内容自相矛盾。

这段文本的原始出处是 `main[3]`（t=18:08:05，2946 bytes）——那是 CodeBuddy 的
**prompt suggestion** 后台调用，system 是 `You are a prompt suggestion generator`，
它的输入里包含了操作方粘贴的终端屏幕：

```
> 记录手机号 [[MASK:PHONE:32RIMP3F]]
● echo [[MASK:PHONE:32RIMP3F]]
```

`>` 后面是输入回显，`●` 后面是模型回复，**两边都是占位符**。

## 3. 但回填本身是成功的（我的对照实验）

既然记录里那次是占位符，必须查清回填到底行不行。做法：取 `main[2]` 的**原始 body**
（140759 字节、6 条 messages、30 个 tools、`stream:true`、`stream_options`），
只把 `[[MASK:PHONE:32RIMP3F]]` 换回 `13800138000`，原样重放给 8788。

```text
status=200
流内文本: 'echo 13800138000'
含真值: True | 含占位符: False
```

再用三个递进用例确认边界：

| 输入 | 结果 |
| --- | --- |
| `记录手机号 13800138000` | 200，文本 `echo 13800138000`（回填成功） |
| 同一进程内，输入刚才生成的 `[[MASK:PHONE:...]]` | **422 `{"error":{"code":"vault_miss"}}`** |
| 输入 18:07 那轮的 `[[MASK:PHONE:32RIMP3F]]` | **422 `vault_miss`** |
| `main[2]` 原始 body（占位符未替换） | **422 `vault_miss`** |

结论：**回填正常；占位符一离开生成它的那个请求就失效。**

## 4. `vault_miss` 是设计行为，不是 bug

规格原文（`openspec/specs/masking-core/spec.md:58`）：

> 系统 SHALL 在回填遇到未知占位符、映射损坏或目标不被允许时终止该输出或工具执行，
> 不得返回部分明文、猜测原值或将占位符静默交给执行器。

`session-isolation/spec.md:5` 也写明：无标头 Agent 不因内容或连接相似而共享状态，
但固定 L0 配置下跨请求生成的占位符是稳定的（所以 `32RIMP3F` 每次都是同一个值）。
**占位符可复现，映射不可复用**——这是隔离边界，不是缺陷。

## 5. 对结论块的修正

```diff
-  - 用户回复 → echo [[MASK:PHONE:32RIMP3F]]（真值回填成功）
+  - 回填验证：取 main[2] 原始 body 把占位符换回 13800138000 重放 → 200，文本 echo 13800138000
+  - 报告原文引用的 echo [[MASK:PHONE:32RIMP3F]] 是占位符，来源是一次占位符跨请求复用（vault_miss）
```

`result: PASS` **维持**。理由换成上面这条：脱敏有原始记录、回填有对照实验，
两者都成立。变的只是证据链，不是结论。

## 6. 复核中发现的真实约束（报告未提及）

**不要在对话里粘贴占位符，否则整个请求会被 422 拒绝。**

`vault_miss` 返回的是 `422 Blocked`，不是"静默保留占位符"。对 OpenAI 兼容客户端来说，
422 是硬错误，SDK 会抛异常、重试也无效，用户只能开新会话。

触发条件不止"手动粘贴"一种，还有：

1. 客户端把某次未回填成功的响应原文存进历史（一次失败即永久污染该会话）
2. 多客户端共用同一份会话记录
3. 手工复制占位符做测试（本次就是）

这一条目前只存在于规格里，`docs/usage.md` 没写给使用者看。建议补一句接入注意事项，
不属于代码改动。

## 7. 报告里另外两条我要确认的

- **「`CODEBUDDY_MODEL` 只影响后台，主对话看 `settings.json` 顶层 `model`」**：
  和记录一致——`main[0]/main[1]`（18:06:43、18:06:50）是主对话且 model 已是 `interop-echo`，
  说明改顶层字段确实生效。这条踩坑记录有价值，建议进项目记忆。
- **「`--resume` 会把主模型锁在旧值」**：这一条我无法独立验证（需要交互式会话），
  记录为**操作方观察**，不作为已证事实。

## 8. 复现命令

```bat
:: 假设 recorder(8443) 与 serve(8788) 在跑
python -c "import urllib.request,json;print(json.load(urllib.request.urlopen('http://127.0.0.1:8443/__seen'))[-1]['masks'])"
```

对照实验（真值 vs 占位符）：

```bat
:: 真值 → 200，回填成 13800138000
curl -s -X POST http://127.0.0.1:8788/v1/chat/completions -H "content-type: application/json" ^
  -d "{\"model\":\"interop-echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"记录手机号 13800138000\"}]}"

:: 占位符 → 422 vault_miss
curl -s -X POST http://127.0.0.1:8788/v1/chat/completions -H "content-type: application/json" ^
  -d "{\"model\":\"interop-echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"记录手机号 [[MASK:PHONE:32RIMP3F]]\"}]}"
```
