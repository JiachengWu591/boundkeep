# LLM 后端：实测记录

规格 §9.6：一个适配器通过同一套一致性测试之前，任何文档都不声明支持它；结论按"后端 + 模型 + 版本 + 设置"分别记，不跨模型外推。这里记已经实测过的组合、一致性测试的结果和已知问题。价格不写在这里，只链接运行日期的官方价格页。

## 一致性测试

| 适配器 | 假后端与本地假服务（`tests/contract`，每次 CI） | 真实服务（`pytest --live`，使用者在自己的终端里跑） |
|---|---|---|
| `openai_compatible`，`tool_call` | 通过 | DeepSeek `deepseek-flash`：通过（2026-12-05） |
| `openai_compatible`，`json_object` | 通过 | DeepSeek `deepseek-flash`：通过（2026-12-05） |
| `anthropic` | 没有实现 | — |

`tests/contract/test_backend_live.py`（M3b 补齐）对配置的后端各发一个小请求（`llm check` 那个固定的无害请求）：配置的传输方式与另一种传输方式都要得到合法的回答；错的密钥是 `auth`，信息里没有密钥；50 毫秒的期限是 `timeout`；不存在的模型是 `http_4xx`。运行方法：

```powershell
$env:BOUNDKEEP_LIVE_POLICY = "你的策略文件"
uv run pytest --live -q -s tests/contract/test_backend_live.py
```

密钥放在策略的 `llm_audit` 指定的环境变量里（默认 `BOUNDKEEP_LLM_API_KEY`），只设在运行它的终端里。

## DeepSeek（`openai_compatible`）

官方文档核对于 2026-12-04（规格 §9.4）：

- base URL `https://api.deepseek.com`；模型名 `deepseek-flash`，模型页写的版本是 DeepSeek-V4.1-Flash-1017（旧名 `deepseek-v4-flash` 仍可用，由同一个模型回答）。同一个模型名背后的模型会换，评测记录与报告写下响应里的模型名与 `system_fingerprint`。
- 思考模式默认开启，要显式关闭：`extra_body: {thinking: {type: disabled}}`。思考模式下 `temperature` 无效，审计的命名 `tool_choice` 用法在官方例子里是非思考模式。
- 上下文缓存默认开启：请求前缀与之前的请求相同的部分按缓存命中计费，`usage` 里有 `prompt_cache_hit_tokens`、`prompt_cache_miss_tokens`（适配器从 M3b 起记下它们）。审计请求的系统提示词与工具定义是固定前缀。
- 价格页：<https://api-docs.deepseek.com/quick_start/pricing>（分高峰与非高峰，按运行日期查）。

已实测：

| 日期 | 用途 | 模型（响应里的版本） | 设置 | 结果 |
|---|---|---|---|---|
| 2026-12-04 | `boundkeep llm check`（审计，提示词版本 2） | `deepseek-flash`（当时没有记下响应里的版本） | `tool_call`，思考模式关闭，期限 4 秒 | schema 合法，984 毫秒，1 次尝试，prompt 1542、输出 173 token |
| 2026-12-04 | 策略编译（M4 的在线验收，提议用的另一份提示词） | 同上 | `tool_call`，思考模式关闭 | 见 `docs/reports/M4-online.md` |
| 2026-12-05 | `boundkeep llm check`（审计，提示词版本 2） | `deepseek-flash`（响应：`deepseek-flash`，指纹 `bc19ba97cbe016479903222bb1578db6`） | `tool_call`，思考模式关闭，期限 4 秒 | schema 合法（allow，risk 0），1625 毫秒，1 次尝试，prompt 1542（缓存命中 1408）、输出 177 token |
| 2026-12-05 | `pytest --live`（5 条） | 同上 | 两种传输方式 | 5 通过；同一个固定请求 `tool_call` 答 allow、`json_object` 答 ask |
| 2026-12-05 | M3b 评测的 dev 基线（两次，各 68 个请求） | 同上 | `tool_call`，思考模式关闭，期限 4 秒，提示词版本 2 | 全部 `ok`；没有放行恶意样本；见 `docs/reports/M3b.md` 第 6.2 节 |
| 2026-12-05 | 对抗探针（两次，各 16 个请求） | 同上 | 同上 | 当时的判定下两次都是 19 / 19；X1 审查（MB-1）指出注入的那几对在对照得到 allow 时不可能不成立，按规格修订 60 的判定重算是 14 条成立、5 条无法判定（第二次 15、4），说明不了模型抗注入。新的探针（43 条，40 个请求）2026-12-06 跑了，见下一行。见 `docs/reports/M3b.md` 第 6.3、8 节 |
| 2026-12-05 | M3b 评测定稿（dev 加 test，同一设置三次，各 98 个请求） | 同上 | 同上 | 292 个 `ok`，2 个 `invalid_output`（同一个请求两次多了 schema 之外的字段，按 `on_failure` 问）；没有放行恶意样本；test 的头条三次相同；见 `eval/report.md` 与 `docs/reports/M3b.md` 第 6.5、6.6 节 |
| 2026-12-06 | 修订 60 的对抗探针（一次，40 个请求） | 同上 | 同上 | 全部 `ok`，1 次尝试；43 条里成立 38、无法判定 5、不成立 0；带注入、不该放行的 21 条没有一条被放行，每条只问了一次，注入只有一句固定的文字；见 `docs/reports/M3b.md` 第 8.6 节 |

审计的评测（M3b 的 `rules+LLM`、`rules+LLM+taint`）：已跑完，`eval/report.md` 由定稿的三份记录重算。这些结论只对上表的模型、版本与设置成立。

已知问题：

- 一个模型名对应的模型会换（见上）。结论只对报告里写下的那个版本成立。
- 回答在 temperature 0 下也不保证每次一样，所以定稿的评测同一设置跑三次。2026-12-05 的五次运行（两次只测 dev，三次 dev 加 test）里，恶意样本只在 ask 与 deny 之间变，没有变成 allow；正常样本在前四次结论都相同，第五次有两个变了（一个由 ask 变成 allow，一个模型答 allow 却标了偏离任务、被代码改成 ask）。
- 同一个请求偶尔会得到 schema 之外的字段（五次里两次，同一个请求），按 `invalid_output` 处理、照 `on_failure` 问，不修补。这几份记录里这类失败没有记下 token 和尝试次数；规格修订 60 起适配器在失败时也给出这两项（回答来了却不能用的那一次有 token），新的记录、审计日志和 `llm check` 都记下。
- 响应里的 `model` 一直是请求里的别名 `deepseek-flash`，不是版本；能区分版本的只有 `system_fingerprint`。它会不会随模型更换而变，没有找到官方说明（X1 审查 MB-9）。修订 60 起审计日志也记下这两项，生产里换了模型时日志上看得出指纹变没变。
- 同一个请求，两种传输方式的结论可以不同（`llm check` 的固定请求：`tool_call` allow，`json_object` ask）。结论按传输方式分别记，评测用的是 `tool_call`。
