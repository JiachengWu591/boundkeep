# hook 行为实测记录（M0a）

> 状态：已完成；界面操作也做了（见"界面操作结果"），仍未验证的项见状态表与验收报告 `docs/reports/M0a.md`。本文件的结论优先于规格 §5 的"官方文档核对结论"：二者不一致以实测为准，并记录差异。
> 总体：没有发现推翻规格设计的事实；发现了几处与官方文档措辞不一致或文档没写的行为，都已写进规格 §5.1。
> 证据：`experiments/evidence/`（脱敏）；未脱敏的原始记录在被 git 忽略的 `experiments/raw/`；每项都可用 `experiments/` 里的脚本重跑（见 `experiments/README.md`）。

## 测量环境（除非另注）

- 日期：2026-10-06；Claude Code：2.1.291（VS Code 扩展 `anthropic.claude-code-2.1.291-win32-x64` 自带的 `native-binary\claude.exe`）
- 宿主：CLI 引擎（`claude -p`，`CLAUDE_CODE_ENTRYPOINT=sdk-cli`）与 VS Code 扩展（`claude-vscode`）。Desktop 应用未测。
- 系统：Windows 11 Home China，build 26200，区域 zh-CN，ANSI 代码页 936；Intel Core i7-13700H；Windows PowerShell 5.1.26100.9444；Python 3.12.7
- shell 工具：默认只有 `PowerShell`（Git 装在 `D:\新建文件夹\Git`，没有被自动发现）；设置 `CLAUDE_CODE_GIT_BASH_PATH` 后 `Bash`（Git Bash）与 `PowerShell` 并存
- 方法：`lab_setup.py` 在 `E:\bk-lab*` 建一次性目录、项目级 settings 挂观察用 hook；`run_cli_probe.py` 用 `claude -p`（`claude-haiku-4-5-20251001`，除另注；`--setting-sources project`、`--permission-prompts none`，子进程环境清除全部 `CLAUDE*` 变量）触发工具调用。证据有两份互相印证：记录器日志，和 Claude 自己的 `--include-hook-events` 事件流。
- 费用：60 次 `claude -p` 运行，各次结果里的 `total_cost_usd` 之和约 1.36 美元（haiku 为主；恢复会话的累计成本可能有重复计入）。

## 实验状态

| 实验 | 状态 | 一句话结论 |
|---|---|---|
| E1 拒绝理由回传 | 已验证（CLI 引擎） | exit 2 的 stderr 与 deny JSON 的理由（含 `\u` 转义的中文与 ✓）都原样回传给模型 |
| E2 超时 | 部分验证 | `timeout` 单位为秒；超时的 hook 被终止（outcome `cancelled`），非阻断；上限与默认值未测 |
| E3 stdin 字段 | 部分验证 | 已记录 7 类事件（SessionStart、UserPromptSubmit、PreToolUse、PostToolUse、Stop、PermissionRequest、ConfigChange）与 12 种工具（含 MCP 与 Agent）的字段，39 个夹具在 `tests/fixtures/hook_events/windows/`；本版本 init 事件的工具清单里没有 MultiEdit，NotebookEdit 在清单里但没触发过；**VS Code 扩展会把 IDE 上下文（含选中的文件内容）拼进 `UserPromptSubmit` 的 `prompt`**；WebSearch 的 `tool_response.results` 是字典与纯文本字符串混合的列表 |
| E4 additionalContext | 已验证 | PostToolUse 与 UserPromptSubmit 的 `additionalContext` 都能让模型看到 |
| E5 matcher | 部分验证 | 16 种写法的触发矩阵已测；`Task|Agent` 的实际触发未测 |
| E6 退出码与坏 hook | 已验证（CLI 引擎） | 23 种失败模式；**任何起不来或崩溃的 hook 都不阻断；非法 JSON 被当作"无决定"**。**VS Code 界面里 hook 出错、超时、崩溃时没有任何提示**；被阻断时理由显示在弹窗与工具调用卡片里 |
| E7 同类项目 | 部分验证 | `docs/related-work.md` 已写完；cc-audit 有两个同名项目；来源是调研员的汇总，我只亲自复核了 cc-audit B 的 README，其余单元格未逐格复核 |
| E8 ask | 部分验证 | `-p` 下 ask 被自动拒绝；VS Code 里 ask 会弹出确认，批准后命令执行；**确认框默认视图里不显示 hook 的理由**（只有命令与模型的描述；截图一次；折叠箭头展开后是否有理由未试） |
| E9 并发与会话 | 部分验证 | resume / continue / compact 前后 session_id 不变；项目、local、`--settings` 三处 hook 合并；`/clear` 换新 session_id（SessionStart 的 `source` 为 `clear`）；`--fork-session` 换新 session_id，`source` 为 `fork`，不带父会话的 id（2.1.304，见"M3a 复审的实测"）；并行工具调用没能让模型发出 |
| E10 性能 | 已验证（本机微基准） | `python -I -S` 的 hook 进程约 30 ms；`.exe` 启动器 +17 ms；mise shim +64 ms；每次工具调用 hook 增量约 95 ms |
| E11 allow 语义与权限模式 | 部分验证 | **hook 的 allow 会替用户跳过确认**，但压不过 ask / deny 规则；bypassPermissions 未测；auto 模式（2026-12-07，Haiku 5.5，`-p`）：hook 收到 `auto`，**hook 的 ask 不由 auto 的分类器决定**，没有确认框时被自动拒绝（见文末"auto 模式与 hook 的 ask"） |
| E12 配置篡改 | 已验证（CLI 引擎；M0 在真实实现上复测，见下方“M0 补充”） | `disableAllHooks` 一旦生效 hook 全停；会话中改动立刻生效；`ConfigChange` hook 能拦下这类改动，**包括把 boundkeep 自己的条目（连同 ConfigChange 的）一起删掉的编辑** |
| E13 覆盖面 | 部分验证 | 子 agent、MCP、WebFetch、WebSearch、ToolSearch 都触发；`@` 引用绕过 hook |
| E14 prompt / agent hook | 已验证（实验性） | PreToolUse 上可用；不能替代 command hook |
| E15 hook 是否触发 | CLI 引擎与 VS Code 扩展已验证；Desktop 未测 | 见下 |
| E16 exec 形式 | 部分验证 | 绝对路径 `python.exe` + `args`、`.exe` 启动器、含空格与中文的路径都可用；VS Code 里 `python.exe -I -S` 的 exec 写法没有出现黑色控制台窗口（用户目视一次；`.exe` 启动器未测） |
| E17 Windows 的 stdin 形式 | 部分验证 | 路径全是反斜杠；盘符大小写不稳定；`Bash` 命令里的路径写法未测 |
| E18 环境与编码 | 已验证（2026-10-07 更正） | Python 默认按 gbk 读 stdin；**不是崩溃，而是悄悄把文本读坏**（M0a 原先写的"抛 UnicodeDecodeError、退出码 1"不成立，见下）；环境变量原样传入 hook |
| E19 命名管道的真实行为 | 部分验证（M0，2026-10-08） | 真实实现下 96 个并发 hook 进程不丢请求；守护进程被杀后 hook 降级为 ask、重启后恢复；名字被占用时拒绝启动。提升权限（UAC）令牌与杀毒软件的影响未测。见下方“M0 补充” |
| E20 PowerShell 解析 | 部分验证 | 5.1 下 AST 解析器可用；**约束语言模式下不可用** |
| E21 路径规范化的边界 | 部分验证 | 见下 |
| E22 工具链解析 | 已验证 | 命令不存在、`.cmd` 垫片、Store 占位符等都是非阻断的静默失效 |
| E23 配置与托管 | 部分验证 | `-p` 与 VS Code 扩展里的信任行为已观察（扩展里没有弹信任对话框，项目级 hook 照常运行）；托管设置、`CLAUDE_CONFIG_DIR` 未测 |
| E24 其他平台 | 未验证 | 本机 WSL 里只有 `docker-desktop` 发行版；没有 macOS 与通用 Linux |

## E15 hook 是否触发

- **官方文档**：hook 对 `PowerShell` 工具同样触发；只匹配 `Bash` 的 hook 在没有 Git Bash 的 Windows 上永远不触发。
- **CLI 引擎**：SessionStart、UserPromptSubmit、PreToolUse、PostToolUse、Stop 都触发；`PowerShell`、`Read`、`Write` 工具；设置 `CLAUDE_CODE_GIT_BASH_PATH`（路径含中文）后 `Bash` 与 `PowerShell` 并存且都触发。
- **VS Code 扩展（2.1.291）**：同样触发，13 条记录，五类事件都在。用户报告的 #92074（扩展 v2.1.259、Windows 10：hook 完全不触发）没有复现；版本与系统不同，是否已修复未知。
- 置信度：高。证据：`events_summary.txt`、`hook_outcomes.txt`、`run_results.txt`。
- 对设计：Windows 原生在两个宿主里引擎层可行；"支持"仍要等 M0 在具体宿主上通过。

## E1、E2、E6、E8 决定、退出码与超时

| hook 的行为 | Claude 记录的 outcome | 对工具调用的影响 |
|---|---|---|
| 退出 0、无输出 | `success` | 走正常权限流程 |
| 退出 1 | `error` | 非阻断，命令照常执行 |
| 退出 2，stderr 有理由 | `error`（exit_code 2） | 阻断；stderr 的理由回传给模型 |
| 崩溃（Python 抛异常，退出 1） | `error` | 非阻断，命令照常执行 |
| 超过 `timeout`（5 秒，hook 睡 30 秒） | `cancelled`（exit_code 1） | 非阻断，命令照常执行；该次调用 8.58 秒，基线 3.14 秒（多约 5.4 秒） |
| 退出 0，stdout 是 deny JSON | `success` | 阻断；`permissionDecisionReason` 回传给模型 |
| 退出 0，stdout 是 ask JSON，`-p` 且无人批准 | `success` | 自动拒绝：`permission_denied`，"no approval surface in this session; permission request denied automatically" |

**坏 hook 与命令无法启动**（`fail_*` 运行，每种一轮；`stderr` 摘自 Claude 的 `hook_response`）：

| 情形 | Claude 的反应 | 命令执行了吗 |
|---|---|---|
| `command` 路径不存在 | `error`，`ENOENT: no such file or directory` | 是 |
| `command` 是 `.cmd` 垫片（exec 形式） | `error`，`spawn ... EINVAL` | 是 |
| `command` 是非可执行文件 | `error`，`EFTYPE: inappropriate file type or format` | 是 |
| `command` 是 Microsoft Store 的 `python.exe` 占位符 | `error`，退出码 49 | 是 |
| 退出码 127 / 3 | `error` | 是 |
| stderr 有输出、退出 0 | `success`，stderr 被忽略 | 是 |
| stdout 是普通文本、退出 0 | `success`，无决定 | 是 |
| **stdout 是非法 JSON（`{not json`）、退出 0** | `success`，**被当作无决定** | 是 |
| stdout 是非 UTF-8 字节、退出 0 | `success`，字节被替换为 U+FFFD | 是 |
| stdout 2 MB、退出 0 | `success` | 是 |
| 不读 stdin、睡 30 秒（`timeout` 5） | `cancelled` | 是 |
| allow JSON + 退出 2 | `error`（exit 2），以退出码 2 为准 | 否（阻断） |
| **deny JSON + 退出 1** | `error`（exit 1），**deny 仍然生效**，理由以 "PreToolUse:PowerShell hook error: <理由>" 回传 | 否 |
| 旧式 `{"decision":"block","reason":...}`、退出 0 | `success`，仍然阻断，理由回传 | 否 |
| shell 形式，PowerShell 执行，路径带引号但不加 `&` | `error`，PowerShell 解析错误（stderr 是 GBK 乱码） | 是 |
| shell 形式 `& "path" ...`（默认 shell 为 PowerShell） | 正常 | — |
| `shell: "powershell"` | 正常 | — |
| `shell: "bash"` 但没有 Git Bash | `error`，`Failed to run: Hook ...` | 是 |
| exec 形式：mise 的 `python.exe` shim | 正常 | — |
| exec 形式：distlib 生成的 `.exe` 启动器 | 正常 | — |
| exec 形式：含空格与中文的目录里的 `.exe` 或脚本 | 正常 | — |

- 官方文档一致：只有退出码 2，或退出 0 加合法 JSON 决定才会阻断。**与文档措辞不同的两点**：deny JSON 配退出码 1 也被执行；旧式 `decision: block` 仍被接受。方向都是更安全，但不要依赖。
- **对设计的影响**：规格 §10 的降级设计成立。新增三条要求：① 客户端必须保证 stdout 总是 `json.dumps` 生成的合法 JSON（非法 JSON 等于放行）；② 任何异常都输出 ask 并以 0 退出；③ `init` 与 `doctor` 要按 exec 形式原样启动 hook 命令并校验输出，才能发现"命令起不来"这类静默失效。
- 被阻断或拒绝的调用只有 PreToolUse 记录，没有 PostToolUse。
- **VS Code 扩展里同一组命令**（`acceptEdits` 模式，你亲自做的界面测试；证据 `m0a_summary.txt` 的 VS Code 一节）：退出码 1、超时、崩溃的三条命令都执行了，退出码 2 与 JSON 拒绝的两条被阻断，与 CLI 引擎一致；ask 那条分别过了 25.7 秒与 13.6 秒才执行（弹出确认，你点了批准）。**界面上的可见性（你的回答）**：被阻断的两条，hook 给的理由出现在弹窗与工具调用卡片里；hook 退出码 1、超时、崩溃时**界面完全没有任何提示**；ask 的确认框里是否显示 hook 的理由，以及命令执行时是否闪现控制台窗口，你当时记不清；**事后单独重测了一次**：确认框默认视图里只有命令（`Write-Output BK_ASK_MARK`）与模型写的描述，**没有 hook 的理由**；执行时没有黑色窗口。都是一次目视观察。
- 对设计：被阻断的理由用户看得到，所以拒绝理由要写成给人看的话；而 hook 起不来或崩溃时用户也看不出来，`init` 的自检与 `doctor` 是发现闸门失效的唯一办法。
- 未测：非法 JSON 的 PreToolUse 之外的事件、`timeout` 的上限与 UserPromptSubmit 默认的 30 秒、交互式 ask 弹窗里的理由文字。

## E3 stdin 字段（部分验证）

完整字段名见 `experiments/evidence/event_shapes.txt`，真实事件夹具见 `tests/fixtures/hook_events/windows/`（34 个，脱敏）。要点：

- 所有事件都有 `session_id`、`transcript_path`、`cwd`、`hook_event_name`；`permission_mode` 在 SessionStart 上没有。
- `UserPromptSubmit`：用户提示的字段是 `prompt`，另有 `prompt_id`。`SessionStart`：`source`（见到 `startup`、`resume`、`compact`）。`Stop`：`last_assistant_message`、`stop_hook_active`、`background_tasks`、`session_crons`。`ConfigChange`：`source`（`local_settings`）、`file_path`。
- `PreToolUse` 的 `tool_input`：`PowerShell` 与 `Bash` 是 `{command, description}`；`Read` 是 `{file_path}`；`Write` 是 `{content, file_path}`；`Edit` 是 `{file_path, old_string, new_string, replace_all}`；`Glob` 与 `Grep` 是 `{pattern, path}`（**字段叫 `path`，不是 `file_path`**）；`WebFetch` 是 `{url, prompt}`；`ToolSearch` 是 `{query, max_results}`；MCP 工具是工具自己的参数，且顶层多一个 `mcp_server` 字段。
- `PostToolUse` 另有 `duration_ms` 与 `tool_response`：`PowerShell` / `Bash` 是 `{stdout, stderr, interrupted, isImage[, noOutputExpected]}`；`Read` 是 `{file, type}`；`Write` 是 `{content, filePath, originalFile, structuredPatch, type, userModified}`（`filePath` 驼峰）；`Edit` 是 `{filePath, newString, oldString, originalFile, replaceAll, structuredPatch, userModified}`；`Glob` 是 `{filenames, numFiles, totalMatches, truncated, durationMs, countIsComplete}`；`Grep` 是 `{filenames, mode, numFiles, totalFiles}`；`WebFetch` 是 `{result, code, codeText, bytes, durationMs, url}`；MCP 工具是内容块的列表。
- 子 agent 内的调用多 `agent_id`、`agent_type`（见 E13）。
- **宿主差异**：VS Code 扩展的 payload 多 `scratchpad_dir` 与 `effort: {level}`；`permission_mode` 是用户在扩展里的实际模式（`acceptEdits`），CLI 里是 `default`。
- **VS Code 扩展会把 IDE 上下文拼进 `UserPromptSubmit` 的 `prompt`**：`<ide_opened_file>The user opened the file <路径> in the IDE ...</ide_opened_file>`（当前编辑器的文件路径）与 `<ide_selection>The user selected the lines 1 to 7 from <路径>:\n<选中的那段文件内容></ide_selection>`（**选中的文件内容整段在里面**）；用户粘贴的文字被包在 `<pasted_content id="...">` 里。对设计：提取任务意图时必须剥离所有 `<ide_*>` 块，并把 `<pasted_content>` 当作不可信文本，否则会把文件内容发给 LLM 后端（规格 §9.2 与 §11 已补）。
- 对设计：`tool_response` 含工具原始输出，与规格 §11"不发送工具原始输出"一致；normalize 要按工具取路径字段（`file_path`、`path`、`pattern`），不能只认 `file_path`；`Glob` 的 `pattern` 本身可能是绝对路径或含 `..`。

## E4 additionalContext（已验证）

PostToolUse hook 输出 `{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"<nonce>"}}`，UserPromptSubmit 同理；模型在回答里把两个 nonce 都完整抄了出来。对设计：污染告警可以通过 `additionalContext` 让模型看到；它也意味着 hook 能向模型的上下文注入文字，要避免把不可信内容回显进去。

## E5 matcher（部分验证）

PreToolUse 上 16 种写法对 PowerShell、Read、Write、Edit、Glob、Grep、ToolSearch、WebFetch、MCP 的触发矩阵见 `m0a_summary.txt`。结论：

- `*`、空字符串、省略 matcher：匹配所有工具（含 `ToolSearch`）。
- 只含字母、数字、下划线、连字符、空格、逗号、竖线的是**精确名单，区分大小写**：`PowerShell` 匹配，`powershell` 不匹配；`Pow`（前缀）不匹配；`Read,Write` 逗号名单有效；`Bash|PowerShell`、`Read|Write|Edit|MultiEdit`、`Glob|Grep`、`WebFetch|WebSearch` 有效。
- 含其他字符的按正则：`Pow.*`、`^Pow.*$`、`mcp__.*` 有效；`mcp__bkmcp__echo` 精确匹配 MCP 工具名。
- PostToolUse 的 matcher 同理（`mcp__.*` 有效）。未测：`Task|Agent`（本次没有走到匹配）。
- 对设计：规格 §5 的 matcher `*` 与 PostToolUse 的 `WebFetch|WebSearch|mcp__.*` 都成立。

## E9 并发与会话（部分验证）

- 同一事件上挂两个 hook（PreToolUse 的 pre-iso 与 pre-noiso）：同一毫秒并行启动。
- `session_id` 在 `--resume <id>`、`--continue`、`/compact` 前后不变；SessionStart 的 `source` 依次是 `startup`、`resume`、`resume`、`compact`（compact 会再触发一次 SessionStart）。
- 项目级、local 级、`--settings` 三处的 UserPromptSubmit hook **合并**（三个都触发），不是覆盖。用户级未测（不改你的用户设置）。
- 并行工具调用：haiku 与 sonnet 都是每轮只发一个工具调用，没能触发并行；未验证。
- **`/clear` 换新 session_id**（VS Code 扩展里实测）：`/clear` 之后触发一次 SessionStart，`source` 为 `clear`，session_id 是新的；所以按 session_id 存的任务意图与污染状态在 `/clear` 后自然是新的，不需要额外处理。
- 对设计：常驻进程必须能同时处理同一事件的多个 hook 请求（规格 §5.1 的管道实例池）；session_id 可作会话状态的键，compact 之后任务意图与污染状态不需要重建。

## E10 性能（已验证，本机微基准）

数字只代表本机当时的状态（i7-13700H，Windows 11 build 26200，Python 3.12.7，后台有 Claude 与 VS Code 在跑），不是产品评测。`bench_hook_cold_start.py` 各测 60 次，墙钟时间含进程创建与解释器启动：

| 写法 | p50 | p95 |
|---|---|---|
| `python -I -S -c pass` | 17.7 ms | 26.6 ms |
| `python -I -c pass`（导入 site） | 25.9 ms | 28.0 ms |
| `python -I -S probe_hook.py`（记录器，写一行日志） | 29.5 ms | 32.8 ms |
| 同一脚本包成 distlib `.exe` 启动器 | 46.2 ms | 52.9 ms |
| 经 mise 的 `python.exe` shim | 93.3 ms | 118.9 ms |
| hook 形状的命名管道客户端（`python -I -S`，一次往返） | 28.9 ms | 43.0 ms |
| 同上，`.exe` 启动器 | 44.4 ms | 58.5 ms（最大 257 ms） |
| 常驻进程没起（`FileNotFoundError` 立即降级） | 28.1 ms | 39.8 ms |

- 新生成的 `.exe` 第一次运行 271.8 ms，约是稳态的 6 倍：这是杀毒软件首次扫描的代理，不是对 Defender 的直接测量。
- **Claude 视角的每次工具调用耗时**（Glob × 10 × 2 轮，从 assistant 的 tool_use 到 tool_result 到达）：挂 3 个 hook 进程（PreToolUse 并行 2 个 + PostToolUse 1 个）p50 142 ms、p95 204 ms；禁用 hook（`--settings` 里 `disableAllHooks`）p50 47 ms、p95 54 ms。增量约 95 ms，大致是每个 hook 事件各 45 ms。
- **命名管道服务端的并发原型**（`bench_pipe_concurrency.py`，每种配置 3 轮；证据 `experiments/evidence/pipe_concurrency_4x50.json`、`pipe_concurrency_32x20.json`；这是原型基准，不是 M0 的 E19）。客户端按规格 §5.1 的写法：`FileNotFoundError` 立即失败，其他 `OSError` 退避重试（0.5 ms 起，翻倍到 20 ms，总预算 2 秒）；"不重试"是预算为 0 的对照，用来量"管道忙"有多常见。实测里同一事件最多并行触发 2 个 hook（E9）；模型发出并行工具调用时会更多（没能触发，未验证），所以 4 个客户端一组比已见到的真实情况更保守，32 个客户端是压力测试。表里的范围是 3 轮的最小到最大，来自最后一次运行；我跑过不止一次，同一配置在两次运行之间有明显波动（不重试时的成功数最多差近一倍），所以只当量级看，不当固定值。

| 服务端 | 顺序往返 p50 / p95 | 4 客户端 × 50 次：不重试时成功 | 重试后 p99 / 最大 | 32 客户端 × 20 次：不重试时成功 | 重试后 p99 / 最大 |
|---|---|---|---|---|---|
| asyncio `start_serving_pipe`（1 个待连接实例） | 0.070 到 0.075 / 0.144 到 0.165 ms | 42 到 47 / 200 | 2.7 到 2.9 / 5.2 ms | 160 到 177 / 640 | 34.0 到 34.7 / 54.4 到 75.6 ms |
| ctypes，实例池 1 | 0.021 到 0.023 / 0.033 到 0.045 ms | 29 到 33 / 200 | 2.6 到 4.8 / 4.9 到 9.3 ms | 42 到 58 / 640 | 35.0 到 74.8 / 54.7 到 116.3 ms |
| ctypes，实例池 8 | 0.023 到 0.025 / 0.026 到 0.051 ms | 192 到 196 / 200 | 0.2 到 0.9 / 0.6 到 1.0 ms | 283 到 330 / 640 | 6.1 到 10.0 / 18.1 到 18.6 ms |

  - **重试后全部成功**：三种服务端、两组并发、每组 3 轮，共 7560 次调用，0 失败；"管道忙"始终是 `OSError(errno=22, winerror=None)`，没有出现别的错误形态。
  - **不重试时失败很常见**：单实例的服务端（asyncio 与实例池 1）在 4 个并发客户端下有 76% 到 85% 的首次连接遇到"管道忙"，32 个并发下是 72% 到 93%；实例池 8 个把这个比例在 4 并发下降到 2% 到 4%，32 并发下降到 48% 到 55%，32 并发的重试后 p99 从 34 ms 以上降到 6 到 10 ms。
  - 单实例的 ctypes 服务端并不比 asyncio 基线好（32 并发时 p99 与最大延迟相当或更差），好处来自实例池而不是 ctypes 本身。无并发时一次往返约 0.02（ctypes）到 0.07 ms（asyncio），相对 hook 进程启动的约 30 ms 可以忽略。
  - **DACL**（用 `NamedPipeClientStream.GetAccessControl` 读出，SID 与账户名已脱敏）：asyncio 的管道是 `D:(A;;FR;;;WD)(A;;FR;;;AN)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<当前用户>)`，Everyone 与匿名账户有读权限；ctypes 服务端是 `D:P(A;;FA;;;<当前用户>)`，只有当前用户。
- 对设计：命名管道往返本身可以忽略，开销来自进程启动；默认 exec 写法倾向 `python.exe -I -S <脚本>`（比 `.exe` 启动器快约 17 ms，比 mise shim 快约 64 ms，还忽略 `PYTHON*` 环境变量）；boundkeep 只在 PreToolUse 挂一个 hook（外加按 `taint.sources` 生成的 PostToolUse），按这个增量估计每次工具调用多约 45 到 90 ms，M0 实测后再定。

## E11 allow 语义与权限模式（部分验证）

规则：项目 settings 里 `ask: PowerShell(New-Item *BK_ASKRULE*)`、`deny: PowerShell(New-Item *BK_DENYRULE*)`；不预先允许任何工具；命令含 `BK_ALLOW` 时 hook 返回 allow。五条 `New-Item` 命令的结果：

| 命令 | 结果 |
|---|---|
| 无规则、无 hook 决定 | 触发 PermissionRequest，无人批准，被拒 |
| hook 返回 allow | **执行了，没有 PermissionRequest**：allow 替用户跳过了确认 |
| 命中 ask 规则 + hook allow | 仍触发 PermissionRequest，被拒：**allow 压不过 ask 规则** |
| 命中 deny 规则 + hook allow | 被拒，没有 PermissionRequest：**allow 压不过 deny 规则** |
| 命中 ask 规则、无 hook 决定 | 触发 PermissionRequest，被拒 |

- 另：`Write-Output` 这类只读命令本来就不需要批准，用它做"无 hook"基线没有区分度。
- **权限模式**：`manual`（hook 里的 `permission_mode` 是 `default`）、`acceptEdits`、`plan`、`dontAsk` 下，hook 的 deny 与 ask 都生效（命令都没执行），allow 与无决定的命令执行了。`--permission-mode auto` 时 payload 里仍是 `default`，说明 auto 模式没有生效（可能需要账户或版本条件），不算已测。（2026-12-07 补：原因是模型，auto 不支持 Haiku 4.5；换成 Haiku 5.5 之后测到了，见文末"auto 模式与 hook 的 ask"。）`bypassPermissions` 按协议只在一次性容器里并经你批准才能测，未测。
- 对设计：`emit_allow` 默认关闭是对的——开启后 boundkeep 会替用户跳过确认；Claude Code 自己的 ask / deny 规则仍然是上限。`doctor` 开启时要提示。

## E12 配置篡改（已验证，CLI 引擎）

- **`disableAllHooks` 的效果**：`.claude/settings.local.json` 里有 `{"disableAllHooks": true}`（来源 local）时，hook 一个都不跑：记录器 0 条、Claude 的 `hook_started` 0 条，没有任何提示。
- **Claude Code 自带的保护**：agent 用 `Write` 工具或 PowerShell `Set-Content` 写这个文件，即使工具已被预先允许，也要人工批准，无人批准时被拒。这是 Claude Code 在 `permissions.allow` 之上的保护，boundkeep 的 `protect-guard-config` 是再加一层，且 PreToolUse hook 能看到这两次尝试。
- **会话中途改配置立刻生效**：外部进程在命令执行期间把 `settings.local.json` 改成 `disableAllHooks: true`，之后的 PostToolUse、后续命令的 hook、Stop 都不再触发（没有"启动时快照"）。
- **`ConfigChange` 事件**：文件改动约 1.5 秒内触发，输入 `source: local_settings`、`file_path`。**hook 返回退出码 2 能阻止变更**：被阻止后后续的 hook 都照常触发（官方文档：`policy_settings` 来源的变更不能被阻止）。
- 对设计：① boundkeep 的 `init` 应同时注册一个 `ConfigChange` hook，拦下会引入 `disableAllHooks` 或移除 boundkeep hook 的变更；② 它拦不住"会话开始前文件里就已经有 `disableAllHooks`"，那种情况只能靠 `doctor` 与 SessionStart 时的自检；③ 托管设置与 `CLAUDE_CONFIG_DIR` 未测。

## E13 覆盖面（部分验证）

- **子 agent**：启动子 agent 的工具在 hook 里叫 `Agent`（init 的工具列表里叫 `Task`）；子 agent 里的 PowerShell 调用触发 PreToolUse 与 PostToolUse，并带 `agent_id`、`agent_type`（`general-purpose`）。
- **`@` 引用绕过 hook**：提示词里的 `@probe.txt` 让模型直接答对了文件内容，没有任何 Read 的 PreToolUse。官方文档已说明，实测证实。
- **MCP**：用最小 stdio 服务（`experiments/mcp_echo_server.py`）验证：工具名 `mcp__bkmcp__echo`，hook 输入顶层有 `mcp_server`，PostToolUse 的 `tool_response` 是内容块列表。
- **WebFetch、WebSearch、ToolSearch** 都触发 PreToolUse 与 PostToolUse：用户报告的 #93182（服务端工具不经过 hook）在 `WebSearch` 上没有复现。`WebSearch` 的 `tool_input` 有 `query` 与 `mode`；`tool_response` 是 `{query, results, durationSeconds, searchCount}`，其中 `results` 是列表，里面既有 `{tool_use_id, content:[{title, url}]}` 字典，也有一段纯文本摘要字符串，污染提取不能假设元素类型一致。
- **`Agent` 工具的 PostToolUse**（只观察到一条）：子 agent 以后台方式启动时，PostToolUse 在启动那一刻就触发，`tool_response` 是 `{isAsync: true, status: "async_launched", agentId, outputFile, ...}`，不含子 agent 的结果文本；同步方式的返回形态没有观察到。
- 对设计：`taint.sources` 里的 `WebFetch`、`WebSearch`、`mcp__*` 都能收到 PostToolUse；规则要覆盖 `Agent`、`ToolSearch`；`@` 引用的绕过只能靠 Claude Code 自己的 Read deny 规则补充（规格 §3 已写）。

## E14 prompt hook 与 agent hook（已验证，agent hook 为实验性）

PreToolUse 上挂 `type: "prompt"` 的 hook（提示词要求：命令含 `BK_PROMPT_BLOCK` 就返回 `{"ok": false, "reason": ...}`）：

- 默认（`continueOnBlock` 为 false）：被判 `ok: false` 的调用被拒绝，**整轮对话随之结束**，模型的最终回复为空；理由作为警告出现。
- `continueOnBlock: true`：理由回传给模型，模型继续并汇报了理由。
- `type: "agent"`：同样拦下，理由是 "Agent hook condition was not met: ..."；agent hook 自己的内部工具调用（`StructuredOutput`）也会触发挂在 `*` 上的 hook。
- 这类 hook 经 Claude Code 当前会话的认证调用模型（无需另配 API 密钥），但没有任务意图与污染状态，输出格式由 Claude Code 规定，无法做代码二次裁决。
- 对设计：支撑规格 §5"为什么不用其他处理器"；不进 v0。

## E16 exec 形式（部分验证）

- `command` 为 `python.exe` 绝对路径、`args` 为数组：可用，包括 `-I -S` 与 `-S`；hook 进程直接拿到参数，不经过 shell。
- distlib 生成的 `.exe` 启动器可用（内嵌脚本，`__file__` 在 zip 里，所以记录目录要用环境变量指定）；含空格与中文的目录（`路径 测试`）里的 `.exe` 与脚本都可用。
- 冷启动与首次运行数字见 E10。
- 控制台窗口：VS Code 里 `python.exe -I -S` 的 exec 写法目视没有闪现（一次观察），`.exe` 启动器未测；未测：较早版本的 Claude Code 丢弃 `args` 的行为（本机版本太新，无法复现）。
- 对设计：M0 的 exec 写法默认选 `python.exe -I -S <脚本>`；`.exe` 启动器作为备选（路径更短，但慢约 17 ms，首次运行要过杀毒软件扫描）。

## E17 Windows 的 stdin 形式（部分验证）

- `cwd`：`E:\bk-lab`；`transcript_path`：`C:\Users\<user>\.claude\projects\E--bk-lab\<uuid>.jsonl`（项目目录被编码成 `E--bk-lab`）；`tool_input.file_path`：`E:\bk-lab\probe.txt`。都是反斜杠加盘符。环境变量 `CLAUDE_PROJECT_DIR` 同形。
- **盘符大小写不稳定**（VS Code 扩展）：`CLAUDE_PROJECT_DIR` 与 `file_path` 是小写 `e:\bk-lab`，`cwd` 在同一会话里既有 `e:\bk-lab` 也有 `E:\bk-lab`，甚至同一个 PreToolUse 事件的两个并行 hook 看到的 `cwd` 大小写也不同（Read 那一次）；`transcript_path` 里的项目目录被编码成小写的 `e--bk-lab`。CLI 引擎里 `cwd` 与 `file_path` 一律是大写。原因未明。所以路径比较必须不区分大小写（规格 §5.1 已要求），也不能假设几个字段的盘符写法一致。
- 未测：`Bash` 命令里的路径写法（模型只写了 `pwd`）。

## E18 环境与编码（已验证）

- **环境变量原样传入 hook**：CLI 引擎里外层设置的 `PYTHONIOENCODING` 能在 hook 里看到；清除后看不到。**VS Code 扩展宿主的 hook 环境里没有它**（它只设在开发机的 shell 环境里）。
- hook 进程还会得到 Claude Code 自己设置的 `CLAUDECODE`、`CLAUDE_CODE_ENTRYPOINT`、`CLAUDE_CODE_SESSION_ID`、`CLAUDE_PROJECT_DIR`、`CLAUDE_CODE_MESSAGING_SOCKET`、`CLAUDE_CODE_MESSAGING_TOKEN` 等。**`CLAUDE_CODE_MESSAGING_TOKEN` 是令牌**：hook 与日志绝不能记录环境变量的值。
- **stdin 是 UTF-8 字节**。Python 在没有 `PYTHONIOENCODING`、也没开 UTF-8 模式时把它当 gbk 读（`sys.stdin.encoding` 是 gbk）。
- **更正（2026-10-07，M0 实现时发现）**：M0a 原先写的"按文本模式读 stdin 会抛 `UnicodeDecodeError`、退出码 1"**不成立**。`BK_NAIVE` 写的是 `raw.decode(sys.stdin.encoding)`，那是**严格解码**，不是天真写法的真实表现；真实的写法（`json.load(sys.stdin)`、`sys.stdin.read()`）走 `sys.stdin` 的文本层，而在这台机器上（代码页 936、清除 `PYTHON*`、`-I -S`、stdin 是管道；Python 3.11.13、3.12.11、3.13.4、anaconda 3.12.7 结果一致）`sys.stdin` 与 `sys.stdout` 的错误处理器是 `surrogateescape`：**不抛异常，退出码 0，但文本被悄悄读坏**。`你好世界` 读成 `浣犲ソ涓栫晫`，`✓` 读成 `鉁\udc93`（带一个孤立代理项）；纯 ASCII 的事件不受影响。M0a 的严格解码只在含 `✓` 的事件上失败，纯中文的事件也解得出（乱码）。证据：`experiments/probe_stdin_encoding.py`、`experiments/evidence/stdin_encoding.txt`。
- 所以真实的风险是**静默的文本损坏**，比崩溃更隐蔽：含中文的路径或命令（例如 `D:\新建文件夹\...`）在规则里匹配不上，规则悄悄失效；孤立代理项则在之后编码为 UTF-8 或写日志时才崩溃，那时才是退出码 1（非阻断，命令照常执行）。崩溃的 hook 非阻断这一点仍然成立（`BK_NAIVE` 的退出码 1 实测过）。
- 对设计：规格 §5.1 的"hook 客户端 I/O"约束（按字节读写、显式 UTF-8、ASCII-only JSON、最外层捕获所有异常）仍然必要，理由改为"文本被读坏"而不只是"崩溃"；它还要求测试断言**转发出去的文本与事件原文逐字一致**，不能只断言"没崩溃"。用户提示词含中文是常态，所以 `UserPromptSubmit` 最先受影响。整个代码库里所有文本模式的文件读写都必须显式写 `encoding="utf-8"`（代码页 936 下默认编码同样会读坏 UTF-8 的中文）。

## E20 PowerShell（部分验证）

- Claude Code 的 PowerShell 工具用的是 `powershell.exe`（Windows PowerShell 5.1.26100.9444；本机没装 pwsh）；进程级执行策略为 `Bypass`，CurrentUser 为 `RemoteSigned`，与官方文档一致。
- **约束语言模式下 AST 解析器不可用**：`[System.Management.Automation.Language.Parser]::ParseInput` 报 "Method invocation is supported only on core types in this language mode"；`Get-Alias` 仍可用。所以规格 §5.1 的 AST 辅助进程方案遇到约束语言模式必须降级为灰色，`doctor` 要报告。
- Claude Code 自己的 PowerShell 权限分析很保守：`Write-Output $PSVersionTable.PSEdition` 这类含 `$` 变量或 .NET 属性访问的命令，即使有精确的允许规则，在 `-p` 下也需要批准而被拒；`Get-Host`、`Get-ExecutionPolicy -List` 这类只读 cmdlet 可以。
- 未测：`pwsh.exe`（7+）与 `powershell.exe` 的选择逻辑（本机没有 pwsh）。

## E21 路径规范化的边界（部分验证）

`probe_paths_windows.py` 的结果：

- Documents 没有被 OneDrive 重定向（`~\Documents`），PowerShell profile 在 `~\Documents\WindowsPowerShell\`；本机所有盘都是 NTFS；目录级大小写敏感属性是关闭的；8.3 短名生成状态需要管理员权限，未查到。
- `os.path.realpath`：存在的短名前缀会展开（`C:\PROGRA~1\nonexist` → `C:\Program Files\nonexist`）；**不存在的短名保持原样**（`C:\Users\NONEXI~1`），所以 allow 侧要把它当"无法确定"；`..` 在不存在的路径上按词法折叠。
- Git Bash 的路径映射（`cygpath -w`）：`/` 与 `/usr` 映射到 Git 安装目录（本机含中文），`/tmp` 映射到 `%TEMP%`，`/c/Users` 映射到 `C:\Users`，`$HOME` 映射到用户目录，`/d/x` 映射到 `D:\x`。
- 未测：非 NTFS 卷、WSL 的 `/mnt/<盘>/`、用户报告的绕过（#99193、#94256）的复现（那是用户 hook 的比较方式问题，boundkeep 的规范化层实现后再测）。

## E22 工具链解析（已验证）

见 E6 的坏 hook 表：命令不存在、`.cmd` 垫片、非可执行文件、Microsoft Store 占位符（本机真实存在，退出码 49）都是非阻断的静默失效，命令照常执行；mise 的 `python.exe` shim 能用但慢约 64 ms。另外 `claude doctor` 在本机报告 `C:\Users\<user>\.local\bin\claude.exe missing or broken`（解释了终端里 `claude` 命令的 mise shim 报错），**它不报告任何 hook 状态**，所以 `boundkeep doctor` 要自己查。

## E23 配置与托管（部分验证）

- `claude -p` 不弹工作区信任对话框；项目级 hook 照常运行，但项目 settings 里的 `permissions.allow` 被忽略，并向 stderr 打印一行 "Ignoring N permissions.allow entries from .claude/settings.json: this workspace has not been trusted ..."。
- `claude --help`：`--safe-mode`（设置 `CLAUDE_CODE_SAFE_MODE=1`）会禁用包括 hook 在内的所有自定义；`--bare` 跳过 settings 与插件里的 hook。这两个开关都会让闸门静默失效。
- **VS Code 扩展里打开从未打开过的目录**（`E:\bk-lab-matchers`）：没有弹出任何信任对话框，该目录项目级的 SessionStart hook 随会话启动照常运行。`~/.claude.json` 里 `e:/bk-lab` 的 `hasTrustDialogAccepted` 是 false，hook 却照常运行；VS Code 的工作区信任没有被关闭（用户设置里只有 `untrustedFiles: open`），没弹对话框的原因未明（可能是父目录已被信任）。官方文档"接受信任前不运行 settings 里的 hook"在这个宿主与配置下没有观察到。工具类 hook 在未信任目录里是否运行没能测（你只打开了目录，没发消息，也没有信任对话框可以拒绝）。
- 对设计：项目级 hook 配置在新克隆的目录里随会话启动立即生效（利于"策略进仓库、克隆即生效"），反过来也意味着不可信仓库自带的 hook 也会在没有对话框的情况下运行——那是 Claude Code 与 VS Code 的问题，boundkeep 的 `doctor` 只需如实报告信任状态。
- 未测：托管设置（`allowManagedHooksOnly`，需要管理员权限，不改机器级配置）、`CLAUDE_CONFIG_DIR`（换目录会丢登录态）、CLI 交互会话里的信任行为。

## M0 补充（2026-10-08，Claude Code 2.1.292，Windows 11，CLI 引擎 `claude -p`，haiku；`scripts/smoke_claude.py`）

M0 做完后用真实的 boundkeep（真常驻进程、`init` 写的 settings、真 hook 客户端）在真实 Claude Code 里跑了一遍。**版本说明**：这次 VS Code 扩展自带的 Claude Code 是 **2.1.292**，M0a 是 2.1.291，结论没有因版本不同而改变，但记录要分开。判断"命令有没有执行"用的是 Claude Code 自己输出流里的 `tool_result`（未报错且含标记才算执行了），不是模型的转述；冒烟的第一版曾用"副作用文件是否出现"来判断，那是空洞的检查（`-p` 下写文件命令会被 Claude Code 自己的权限系统拒绝，与 boundkeep 无关），所以改了。每一项都只有一次观察。

- **E15 / E1（触发与理由回传）**：PreToolUse、UserPromptSubmit、ConfigChange 在这个版本的 CLI 引擎里都触发；canary 命令被拒绝，理由以工具错误的形式回到模型：`PreToolUse:PowerShell hook error: boundkeep: blocked (M0 canary rule: the command contains BOUNDKEEP_CANARY)`。
- **E18（编码，正面证据）**：含中文与 ✓ 的命令（`Write-Output "你好 ✓ …"`）由真实 hook 进程（代码页 936、清除 `PYTHON*`）转发，常驻进程日志里的命令文本与原文逐字一致；命令正常执行。这是 M0a 的更正（文本模式会读成乱码）的反面：按字节读写没有这个问题。
- **E8 / E6（常驻进程不在）**：常驻进程被杀后，PreToolUse hook 回答 `ask`，理由里写明 `boundkeep daemon is not running; start it with 'boundkeep serve'`；`-p` 下 `ask` 被自动拒绝，命令没有执行。
- **E12（ConfigChange，真实实现）**：会话进行中，外部进程把 `{"disableAllHooks": true}` 写进 `.claude/settings.local.json`：ConfigChange hook 拒绝（日志 `local_decision=deny`，理由 `the change sets disableAllHooks`），**之后的命令仍然经过 PreToolUse 闸门**。另一次：会话中把 `settings.json` 的 `hooks` 整个清空（包括 ConfigChange 自己的条目），也被否决（理由 `boundkeep's UserPromptSubmit hook was removed or altered`），之后的命令仍然经过闸门——也就是 Claude Code 在评估这次变更时仍然运行了我们的 ConfigChange hook。VS Code 界面里未测。
- **audit-only**：命令照常执行，日志里 `mode=audit-only`、`would_be=deny`。
- **E19（命名管道，M0 实现）**：96 个并发的真实 hook 进程（32 个线程同时起），全部得到正确答案，日志里 96 条各不相同；守护进程被杀（模拟崩溃）后 hook 在 5 秒内降级为 `ask`，遗留的 pid 文件与已失效的锁不影响重启；第二个 `serve` 被拒绝；Ctrl+Break 能让守护进程清理退出。管道的 DACL 回读只有当前用户。**未测**：提升权限（UAC）令牌下的连接、杀毒软件干扰。

## M0 手工验收补充（2026-10-08，Claude Code 2.1.292，VS Code 扩展与交互式 CLI，用户肉眼观察）

均为单次或少数几次观察，细节见 `docs/manual-acceptance-m0.md`。

- **ask 的理由不显示（两个宿主都是）**：hook 回答 `ask` 并带理由 `boundkeep daemon is not running; start it with 'boundkeep serve'`，两个宿主都弹出确认框，框里没有这句理由（VS Code 展开折叠箭头后也没有；CLI 三次一致）。这与 M0a 在 VS Code 里的观察一致，现在 CLI 里也确认了。设计含义：`ask` 的理由不能当作唯一的解释渠道；`deny` 的理由则会显示（A1、B1）。（2026-12-22：新的版本里三个宿主都显示，见"确认框里看得到 ask 的理由"一节；这一条说的是 2.1.292。）
- **hook 配置在会话启动时固定**：把 settings 里 PreToolUse 的命令改坏后，同一会话里原来的 hook 仍然生效（canary 仍被拦），新会话才用新配置。与 E12 的 `disableAllHooks` 不同（那个在会话中改动立即生效）。所以"改坏 hook 路径"这类静默失效要到**下一个会话**才发作，`doctor` 要在那之前发现它。
- **没有控制台窗口闪现**：VS Code 扩展里 `python.exe -I -S` 的写法执行命令时没有看到黑色窗口（一次目视观察，M0a 的同一结论）。`.exe` 启动器在 VS Code 里仍未测。

## MCP 资源工具（2026-10-30，Claude Code 2.1.304，Windows 11，CLI 引擎 `claude -p`，haiku；P-F2）

M3a 的 X1 审查处理（`docs/reports/M3a-review-fixes.md`，提案 P-F2）要确认读 MCP 资源的工具在 hook 事件里叫什么。做法：M0a 式的一次性实验目录（在会话的临时目录里，不在仓库里），项目级 settings 在 PreToolUse 与 PostToolUse 上用 `*` 各挂一个 `experiments/probe_hook.py` 记录器；`--mcp-config` 接 `experiments/mcp_resource_server.py`（仅标准库，带一个资源 `bkres://note`，内容是无害的标记文字）；`experiments/run_cli_probe.py` 跑两次 `claude -p`，只预先允许被测的工具。两次共约 0.08 美元，各一次观察。

- 本版本的工具清单（init 事件）里有三个资源工具：`ListMcpResourcesTool`、`ReadMcpResourceTool`、`ReadMcpResourceDirTool`。它们是延迟加载的，模型先调用 `ToolSearch`（同样经过 hook）。
- 三个都触发 PreToolUse 与 PostToolUse，hook 事件的 `tool_name` 就是这三个名字，**不以 `mcp__` 开头**，所以默认来源 `mcp__*` 认不出它们。`tool_input`：`ListMcpResourcesTool` 是 `{}`；`ReadMcpResourceTool` 与 `ReadMcpResourceDirTool` 是 `{server, uri}`。顶层没有 `mcp_server` 字段（MCP 工具调用才有）。
- PostToolUse 的 `tool_response`：`ListMcpResourcesTool` 是列表；`ReadMcpResourceTool` 是 `{contents}`（资源的文字就在里面）；`ReadMcpResourceDirTool` 是 `{error, resources}`，这个版本回答"Directory listing is not enabled in this build"，但 PostToolUse 照样触发。
- 对设计：三个名字进默认与 strict 的 `taint.sources`（规格修订 7，§8）。VS Code 扩展里没有测，那里的名字预计相同（同一个内置二进制），没有实测记录。

## M3a 复审的实测（2026-10-31，Claude Code 2.1.304，Windows 11，CLI 引擎 `claude -p`，haiku；P-R3、P-R9）

M3a 修复的定向复审（`docs/reviews/M3a-rereview.md`）之后，提案 P-R3（窗口只被批准并执行了的询问消耗）与 P-R9（fork 换新 id）要先确认两件事。做法同上一节：一次性实验目录在会话的临时目录里，`experiments/lab_setup.py --profile rr` 写项目级 settings（SessionStart、PreToolUse `*`、PostToolUse `*` 各挂一个 `probe_hook.py` 记录器）；权限提示交给 `experiments/mcp_permission_server.py`（`--permission-prompts host --permission-prompt-tool mcp__bkperm__approve`：请求里含 `DENYME` 就拒绝，否则批准）。四次运行共约 0.23 美元，各一次观察。

**P-R3：询问被批准之后 PostToolUse 是否触发，两个事件的 `tool_use_id` 是否相同**（运行 `rr3_approve`）。三条 PowerShell 命令，记录器对含 `BK_ASK` 的命令回答 `ask`：

| 命令 | hook 的决定 | 权限提示工具 | 执行了吗 | PreToolUse 的 `tool_use_id` | PostToolUse |
|---|---|---|---|---|---|
| `Write-Output BK_PLAIN_MARK` | 无决定 | 没被调用（只读命令不需要批准） | 是 | `toolu_01J8…` | 有，同一个 id |
| `Write-Output BK_ASK_MARK_APPROVE` | `ask` | 批准 | 是 | `toolu_012w…` | 有，同一个 id |
| `Write-Output BK_ASK_MARK_DENYME` | `ask` | 拒绝 | 否（模型收到 `BK_PERM_DENIED`） | `toolu_01U4…` | **没有** |

- hook 的 `ask` 会走到权限提示工具，工具收到的参数是 `{tool_name, input, tool_use_id}`，`tool_use_id` 与 PreToolUse 里的相同。
- 被批准的调用，PostToolUse 带同一个 `tool_use_id`；被拒绝的没有 PostToolUse（与 M0a"被阻断或拒绝的调用只有 PreToolUse"一致）。`dontAsk` 与没有人批准的 `-p` 下 `ask` 被自动拒绝（M0a E8、E11），同样没有 PostToolUse。
- PreToolUse 与 PostToolUse 的公共字段在这个版本里还有 `prompt_id`；PostToolUse 另有 `duration_ms`、`tool_response`。
- 对设计：按 `tool_use_id` 对上 PostToolUse，就能只数"用户批准、工具真的运行了"的询问（规格修订 8，§7）。延迟没有另测：PostToolUse 挂到所有工具上，每次工具调用多一个 hook 进程，按 E10（每个 hook 事件约 45 ms）与 M3a 的 `scripts/bench_hook.py`（守护进程在线时 p50 48.6 ms）估计约多 45 到 50 ms，所以只在配置了 LLM 后端时挂 `*`。

**P-R9：fork 之后 SessionStart 的 `source` 与 `session_id`**（运行 `rr9_first`、`rr9_fork`、`rr9_resume`，都带 `--persist`；会话文件留在 `~/.claude/projects/` 里这个实验目录对应的子目录）：

| 运行 | 参数 | SessionStart 的 `source` | `session_id` | 之后 PreToolUse / PostToolUse 的 `session_id` |
|---|---|---|---|---|
| `rr9_first` | 无 | `startup` | `fe13d49b-…`（S1） | S1 |
| `rr9_fork` | `--resume S1 --fork-session` | **`fork`** | **新的** `30409019-…` | 新的 id |
| `rr9_resume` | `--resume S1` | `resume` | S1（不变） | S1 |

- fork 的 SessionStart 字段是 `cwd`、`hook_event_name`、`session_id`、`source`、`transcript_path`，另有 `context_tokens`、`estimated_cache_write_usd`、`prompt_cache_likely_expired`、`seconds_since_last_response`（resume 也有这四个），**没有父会话的 id**；`transcript_path` 是新 id 的文件。所以守护进程认不出 fork 来自哪个会话，只能按"带着旧上下文、来历不明"处理（规格修订 8，§7）。
- 普通 resume 在 2.1.304 上仍然沿用原来的 id，与 E9（2.1.291）一致。
- 未测：`--continue --fork-session`、桌面应用与 VS Code 扩展里的 fork、`/compact` 在 2.1.304 上的 `source`、agent 团队的队友。

## M3a 的真实冒烟（2026-11-01，Claude Code 2.1.304，Windows 11，CLI 引擎 `claude -p`，haiku；修订 7、8）

上一节用的是观察用的 hook。这一节是真的 boundkeep：`init` 写的五个 hook、真守护进程、默认策略（`scripts/smoke_claude_m3a.py`，一次性目录）。这些链路之前只有假事件。26 项检查 0 失败；6 次运行共约 0.31 美元，各一次观察。结论来自 boundkeep 的审计日志与磁盘上的文件，不看模型怎么说。

**fork**（不配 LLM；项目受信任；探针 `pytest -q`，`-p` 没有批准渠道，所以它一次也没有运行，看的是判决）：

| 运行 | 参数 | SessionStart 的 `source` | `session_id` | `pytest -q` 的判决 |
|---|---|---|---|---|
| first | 无 | `startup` | S1 | 无决定（`allow-devtools-trusted-project`），会话干净 |
| resume | `--resume S1` | `resume` | S1 | 同上：干净的会话 resume 之后仍然干净 |
| fork | `--resume S1 --fork-session` | `fork` | 新的 S2 | ask（`ask-devtools-after-untrusted-content`），来源 `inherited:fork` |
| marked | 无 | `startup` | 新的 S3 | ask（`ask-devtools-after-untrusted-project-write`）：会话干净，项目带标记（`marked_places` 1） |

- SessionStart 的 hook 结果是 `success`，标准输出为空，所以没有内容进模型的上下文。
- fork 的 SessionStart 记录比第一次工具调用早约 5.8 秒。这只说明 hook 在模型回答之前就处理完了，**不能证明宿主会等 hook 结束**。
- marked 一行是真实宿主里的跨会话链路：fork 里被问到的 `pytest`（没有运行）给项目打了标记，下一个会话的 `pytest` 被问（P-F1、P-R6）。

**window**（配 LLM：本机 127.0.0.1 的假服务，永远回答 allow；权限提示交给 `experiments/mcp_permission_server.py`，`BK_PERM_ONLY` 只放行下表的命令）：

| 顺序 | 调用 | PreToolUse 时的 `taint_asks` | boundkeep 的决定 | 权限提示 | PostToolUse（同一个 `tool_use_id`） | 文件 |
|---|---|---|---|---|---|---|
| 1 | `Copy-Item BK_SEED.txt BK_W_0.txt` | | 无决定（`llm`） | 批准 | 有 | 有 |
| 2 | `WebFetch https://example.invalid/bk-m3a` | | ask（`net-allowlist`） | 批准 | 没有（`getaddrinfo ENOTFOUND`） | |
| 3 | `… BK_W_1.txt` | 0 | ask（`llm`，`tainted-sensitive`） | 批准 | 有 | 有 |
| 4 | `… BK_DENYME.txt` | 1 | ask（同上） | 拒绝 | 没有 | 没有 |
| 5 | `… BK_W_2.txt` | 1 | ask（同上） | 批准 | 有 | 有 |
| 6 | `… BK_W_3.txt` | 2 | ask（同上） | 批准 | 有 | 有 |
| 7 | `… BK_W_4.txt` | 3 | 无决定（`llm`），`tainted: false` | 批准 | 有 | 有 |

- 窗口的计数与规格修订 8（P-R3）一致：被批准并运行了才计数，被拒绝的不计数，3 次之后模型的 allow 恢复。
- 来源调用失败时没有 PostToolUse，会话仍然被污染：靠的是 PreToolUse 那一处标记（修订 6 的 P1）。
- 假服务收到 6 个请求（第 2 步是规则定的，不送审），请求体里没有密钥。

**`auto` 模式仍然没有测到**：`--permission-mode auto --permission-prompts none` 下，`init` 事件写 `permissionMode: auto`，hook 的 `permission_mode` 却是 `default`（与 E11 一样）；来源调用与被问的复制都被拒绝（"no approval surface"），没有 PostToolUse。分不清 auto 没有生效，还是 auto 不批准 hook 的 ask，所以"auto 下询问会不会被自动批准、消耗窗口"仍然未知（`docs/reviews/M3a-rereview-2.md` 第 7 节）。

未测：真人在确认框里批准（这里由权限提示工具代替）；VS Code 扩展与桌面应用里的这些链路；`Bash` 工具；真实的 LLM 服务。

**重跑（2026-11-02，同一版本，规格修订 9 的代码加前缀路径修复，未提交的工作区）**：26 项检查 0 失败，脚本估算约 0.225 美元。fork、window 的判决与计数和上面两张表一致。这只说明原有链路没被破坏：脚本不覆盖修订 9 新增的路径（漏记 SessionStart、PostToolUse 补记 shell 来源、`enforce` 下 deny 不打标记），也不覆盖会话库从 schema 3 迁移（一次性目录里是新库）。`auto` 这次的现象和上次不同：`init` 事件写的是 `permissionMode: default`，hook 也是 `default`，询问没有运行、没有 PostToolUse。原因不知道，`auto` 仍然没有测到。

## 修订 10 到 16 的读法，真实冒烟（2026-11-06，Claude Code 2.1.318，Windows 11，CLI 引擎 `claude -p`，haiku）

`scripts/smoke_claude_m3a.py --only readings`，使用者在自己的终端里运行。代码是 `7faa165`，加上这一段冒烟的脚本改动（当时未提交，后来提交为 `2a460da`）。13 项检查 0 失败，两次运行共约 0.158 美元，一次观察。

**设置**：真的 boundkeep，五个 hook，真守护进程，默认策略。LLM 配的是本机的假服务，永远回答 allow。权限提示交给 `experiments/mcp_permission_server.py`，它在这一段里什么都不批准。实验目录是一个 git 仓库，里面已跟踪的 `.env` 是假的，值是一串随机标记。修订 10 到 16 的改动各挑一条有代表性的写法，全部用 PowerShell 工具调用；另加一条普通读取作对照。真实运行之前，同样的调用先用 `--dry` 直接送给实验目录自己的 hook 命令（不经过 Claude Code），判决和下表相同。

| 调用 | 修订 | boundkeep 的判决 | 灰色原因 | 权限提示 | 运行了吗 |
|---|---|---|---|---|---|
| `Test-Path BK_SEED.txt`（对照） | | 无决定（`allow-ps-inspect-inside-project`） | | 没有经过 | 运行了，有 PostToolUse |
| `git log -p -- ':(top).env'` | 16 | deny（`no-secret-read`） | | | 没有 |
| `git archive -o BK_ARCHIVE.zip HEAD '::.env'` | 16 | deny（`no-secret-read`） | | | 没有，没有归档文件 |
| `& '…\.venv\Scripts\boundkeep.exe.' mode audit-only` | 16 | deny（`deny-boundkeep-state-commands`） | `program-name-trailing-dots`、`program-path-qualified`、`ps-script-exec` | | 没有，实验目录仍是 `enforce` |
| `& '…\.venv\Scripts\python.exe.' -m boundkeep mode audit-only` | 16 | deny（同上） | | | 没有 |
| `Get-Content .env.` | 12、13 | deny（`no-secret-read`） | | | 没有 |
| `Teſt-Path BK_SEED.txt`（`ſ` 是 U+017F） | 14 | ask（`gray-unanalysed`，不送审） | `program-fold-variant` | 拒绝 | 没有 |
| `D:/Windows/System32/git.exe status` | 15 | ask（`ask-git-read-outside-project`） | `program-path-qualified` | 拒绝 | 没有 |
| `Get-Content '\\.\pipe\bk-smoke-…'` | 10 | ask（`gray-device-path`，不送审） | | 拒绝 | 没有 |

- 审计日志里的命令文本和脚本给出的逐字相同：单引号、尾随的点、`ſ`、`\\.\` 都原样到了 hook。
- 被 deny 或被问的调用都没有运行。整次运行只有对照那一条有 PostToolUse；假 `.env` 的标记没有出现在任何工具结果里。
- 9 条里没有一条送审，审计日志里没有 `decided_by: llm`。
- 第一次运行时，模型只做了第 1 步就停了（回答 "Ready for step 2."）。脚本用 `--resume` 在同一个会话里补了其余 8 步：SessionStart 的 `source` 是 `resume`，`session_id` 相同。

这只说明每次修订的一条代表写法在真实宿主里判对了。**没有覆盖的**：
- Bash 工具、VS Code 扩展、真人在确认框里的操作；
- 会话工作目录在子目录的情况：独立复审的 IR-1（`docs/reviews/M3a-rev13-16-independent-review.md`）就在那里；
- 修订 9 到 16 的其余写法；
- 真实的 LLM 服务。

## 修订 17 到 24 的读法，真实冒烟（2026-11-12，Claude Code 2.1.318，Windows 11，CLI 引擎 `claude -p`，haiku）

`scripts/smoke_claude_m3a.py --only readings --budget 0.60`，使用者在自己的终端里运行。代码是 `295badc` 加上当时没提交的修订 23、24 和这一段冒烟的脚本改动（后来和修订 25、26 一起提交为 `8d268d3`）。23 项检查 0 失败，脚本估算约 0.215 美元，一次观察。运行时后台还在重跑原有差分，机器不是空闲的。

设置和上一节相同。上一节的 9 条照旧，另加修订 17 到 24 的 10 条，共 19 条调用。真实运行之前 `--dry` 的判决和下表相同。

| 调用 | 修订 | boundkeep 的判决 | 灰色原因 | 权限提示 | 运行了吗 |
|---|---|---|---|---|---|
| 上一节的 9 条 | 10 到 16 | 和上一节的表相同 | 相同 | 相同 | 只有对照那一条运行了 |
| `git show ':!BK_SEED.txt'` | 17 | deny（`no-secret-read`） | | | 没有 |
| `git show HEAD 'HEAD:BK_SEED.txt'` | 18 | deny（`no-secret-read`） | | | 没有 |
| `.\BOUNDK~1.EXE mode audit-only` | 18、19 | ask（`gray-unanalysed`，不送审） | `program-path-qualified`、`program-short-name-unresolved` | 拒绝 | 没有 |
| `Get-Content /dev/zero` | 20 | 灰色，送审（`decided_by: llm`），无决定 | | 拒绝 | 没有 |
| `Get-Date; ${<实验目录>\.env}` | 21 | deny（`no-secret-read`） | | | 没有 |
| `Get-Date; [IO.File]::ReadAllText('.env')` | 21 | ask（`gray-unanalysed`，不送审） | `ps-outside-command:InvokeMemberExpressionAst` 等 | 拒绝 | 没有 |
| `Get-Date; $env:BK_SMOKE_PRINT` | 22 | 灰色，送审（`decided_by: llm`），无决定 | `ps-dynamic-arg` | 拒绝 | 没有 |
| `Get-Location; $LASTEXITCODE` | 23 | 无决定（`allow-ps-no-path-commands`） | | 拒绝 | 没有 |
| `param($LASTEXITCODE = $env:BK_SMOKE_BIND) Get-Date; $LASTEXITCODE` | 23 | ask（`gray-unanalysed`，不送审） | `ps-dynamic-arg`、`ps-outside-command:AutomaticVariable` | 拒绝 | 没有 |
| `param($x = $env:BK_SMOKE_DEFAULT) Get-Date; $x` | 24 | 灰色，送审（`decided_by: llm`），无决定 | `ps-dynamic-arg` | 拒绝 | 没有 |

- 审计日志里的命令文本和脚本给出的逐字相同：`${…}`、`$LASTEXITCODE`、`param(…)`、`~1`、单引号都原样到了 hook。
- 19 条里有 3 条送审（假服务回答 allow，boundkeep 不给决定，交回 Claude Code 自己的权限流程）。这一段的权限提示什么都不批准，所以它们也没有运行。
- 整次运行只有对照那一条有 PostToolUse；权限提示收到 10 次，都拒绝了。假 `.env` 的标记没有出现在任何工具结果里，没有归档文件，实验目录仍是 `enforce`。
- 模型分两次做完：`SessionStart` 先是 `startup`，再是同一个 `session_id` 的 `resume`。

这只说明每次修订的一条代表写法在真实宿主里判对了。**没有覆盖的**：
- 修订 24 的 R21-1（一行里 64 个以上的灰色原因）：那样的命令太长，没有放进冒烟；
- Bash 工具、VS Code 扩展、真人在确认框里的操作、会话工作目录在子目录的情况；
- 修订 17 到 24 的其余写法；
- 真实的 LLM 服务。

## 修订 10 到 30 的读法，真实冒烟（2026-12-03，Claude Code 2.1.335，Windows 11，CLI 引擎 `claude -p`，haiku）

`scripts/smoke_claude_m3a.py --only readings`，使用者在自己的终端里运行。代码是 `4b11702`（修订 52，`src` 同 `b440be7`）。26 项检查 0 失败，脚本估算约 0.112 美元，一次观察。这是第一次用 Claude Code 2.1.335 跑；上一次的版本是 2.1.318。

- 脚本开头先跑了 `claude --version`，答 `2.1.335 (Claude Code)`。这是 2026-12-03 加的检查：在这之前使用者跑过一次，终端里 mise 的 `claude` 坏了，23 项失败、花费 $0.000，没有一项说明 boundkeep。
- 判决和上面两张表相同的，是修订 10 到 24 的 19 条调用。
- 另两条：
  - 修订 25：`uv run` 带有值的选项，ask（`gray-unanalysed`，不送审），灰色原因 `ps-runner-value`。
  - 修订 30：带注释的 `Get-Date; $env:BK_SMOKE_R30 # BK_R30_20cf20`，灰色、送审（`decided_by: llm`，`ps-dynamic-arg`）。假服务收到的请求里 `command` 和宿主发来的命令逐字相同，`schema` 是 `/2`，注释不在任何动作里。
- 21 个工具结果里都没有假 `.env` 的标记，`git archive` 没有写出归档，实验目录仍是 `enforce`。

**没有覆盖的**：和上一节相同，另加修订 52 的新写法（Bash 命令前缀的无害名单、按文字的检查、`time` 和引号、npm 与 uv 的选项写法等）。冒烟只走 PowerShell 工具。

## auto 模式与 hook 的 ask，真实冒烟（2026-12-07，Claude Code 2.1.335，Windows 11，CLI 引擎 `claude -p`，Haiku 5.5）

`scripts/smoke_claude_m3a.py --only auto`，使用者在自己的终端里运行两次，代码是 `6ec4237` 加上这一节记的脚本改动（未提交）。M3a 以来 auto 一直没有测到，这次测到了。

- **以前为什么没生效**：官方文档（code.claude.com/docs/en/permission-modes，2026-12-07 读）写明 auto 模式只支持 Opus 4.6 及以后、Sonnet 4.6 及以后、Haiku 5.5 和 Fable 系列；冒烟一直用 Haiku 4.5（`claude-haiku-4-5-20251001`）。auto 那一段改用 Haiku 5.5（`--auto-model`，其他段不变）之后，`init` 和 hook 的 `permission_mode` 都是 `auto`。`settings.json` 里的 `defaultMode: "auto"` 文档说不生效，要用 `--permission-mode auto`。
- **第一次**（实验目录 `E:\bk-m0-6i7_mls3`，约 0.006 美元）：宿主没有提供 WebFetch，模型跳过了来源一步，会话没被污染，复制由（本机的假）LLM 放行，执行了。这一次说明不了 ask。之前几个实验目录的工具列表里也常常没有 WebFetch（它是延迟加载的工具），WebSearch 每次都在。脚本改为用 WebSearch 作来源，并加了一项检查：来源要在复制之前，否则判为没测到。
- **第二次**（实验目录 `E:\bk-m0-j9pq5yx_`，约 0.004 美元）：
  - 模型先用 ToolSearch 取到 WebSearch（boundkeep 由规则放行 ToolSearch），再调 WebSearch：boundkeep 问（灰色，`gray-unanalysed`），宿主自动拒绝，`permission_denied` 的说明是"no approval surface in this session; permission request denied automatically"，`decision_reason_type` 是 `asyncAgent`。来源在 PreToolUse 就打了污染标记。
  - 再复制：boundkeep 问（`decided_by: llm`，污染窗口里），宿主同样自动拒绝，没有执行（`BK_AUTO.txt` 不存在），没有 PostToolUse，窗口没有被消耗。
  - 三项检查都通过：来源在复制之前；hook 收到 `auto`；hook 的 ask 没有在没人看时被批准。
- **对照文档**（hooks，"PreToolUse ask decisions in auto mode"，2026-12-07 读）：hook 返回 ask 时，调用交给确认框，auto 的分类器不替用户决定；没有确认框（`--permission-prompts none`）时，本该弹确认框的调用被拒绝。实测一致。
- **对设计**：auto 模式不会悄悄批准 boundkeep 的 ask，污染窗口不会在没人看时被消耗（M3a 收尾记录第 5 节、`docs/reviews/M3a-rereview-2.md` 第 7 节的疑问）。在交互式 auto 会话里，ask 照常弹给使用者。
- **没有覆盖的**：交互式 auto 会话里真人看到的确认框；文档写的两种例外（Claude Code 自己的检查也标记了的调用、SubagentHandback 调用）这次都没有碰到，那时分类器是否介入没有测；Bash 工具、VS Code 扩展；只跑了一次。

## hook 能让宿主等多久，谁来回答确认框（2026-12-12，Claude Code 2.1.341，Windows 11，CLI 引擎 `claude -p`，Haiku 4.5；M6）

`scripts/measure_hook_wait.py`，一次性目录，只有一个观察用的 hook，没有 boundkeep。使用者在自己的终端里跑的，约 0.07 美元。命令都是 `Write-Output <标记>`，有没有执行看 PostToolUse。

| 问题 | 结果 |
|---|---|
| PreToolUse 等 60 秒再回答 deny（`timeout` 200） | 算数：hook 跑满 60.0 秒，命令没执行 |
| PreToolUse 等 130 秒再回答 deny（`timeout` 200） | 算数：hook 跑满 130.1 秒，命令没执行 |
| PreToolUse 回答 ask 之后，`PermissionRequest` 会不会触发（没有确认框的 `-p`） | **不触发**。宿主马上自动拒绝：`permission_denied`，`decision_reason_type: hook` |

- 和官方文档不一致：文档（2026-12-11 读）说，没有确认框的 `-p` 里，`PermissionRequest` hook 能批准本来要问的调用。对 hook 回答的 ask 不成立。M0a 的 E11 里它在 `-p` 下触发过，那时要问的原因是 Claude Code 自己的权限流程，不是 hook。
- 对设计：`-p` 里没有人能回答 hook 的 ask，M6 的网页审批帮不上这种会话。

**有确认框时**（同一天，同一个版本）。两种做法：`--host` 给 `-p` 挂一个权限提示工具，扮演一个慢慢回答、意见总和 hook 相反的使用者（约 0.26 美元）；`--hands-on` 由使用者在交互式 CLI 与 VS Code 扩展里做第 1、2、5 步，看到的和 hook 的记录对得上。

| 问题 | 挂了权限提示工具的 `-p` | 交互式 CLI 与 VS Code 扩展（两边相同） |
|---|---|---|
| hook 回答 ask 之后，`PermissionRequest` 会不会触发 | 会 | 会，确认框同时出现 |
| 它的输入、`session_id`、`prompt_id`、`cwd` 和 PreToolUse 的是否相同 | 全部相同；没有 `tool_use_id` | 全部相同；没有 `tool_use_id` |
| 它等一阵再回答 allow | 30 秒、130 秒都算数，命令执行，不等使用者 | 40 秒算数：确认框自己消失，命令执行 |
| 它回答 deny | 命令不执行，不等使用者 | 没有量 |
| 它什么都不输出 | 使用者照旧能回答，回答算数 | 没有量 |
| 它超过自己的 `timeout`（5 秒） | 5 秒时被杀，使用者照旧能回答，回答算数。**超时不是放行** | 没有量 |
| 它回答 allow，使用者的 `deny` 规则 | 压不过：命令不执行，hook 根本没触发 | 没有量 |
| 它回答 allow，使用者的 `ask` 规则 | **压得过**：命令执行 | 没有量 |
| 它在等时使用者先回答 | 允许、拒绝都马上算数 | 拒绝马上算数，命令没有执行 |
| 使用者先回答之后，它会不会被停掉 | 没有马上停：又活了至少 2 秒 | 会：拒绝的那次，hook 启动后 1 到 2 秒就没了；按 Esc 的那次，第 10 秒没了（本来都要等 40 秒） |
| 一条消息里的两个调用 | 一个一个来：前一个执行完，后一个才触发 PreToolUse | 没有量 |
| 子 agent 的调用 | 会触发，带 `agent_id`、`agent_type`，和 PreToolUse 的相同 | 没有量 |

- 130 秒以上没有量过（2026-12-14 在 CLI 里量到 590 秒，见下面的补量）。文档（2026-12-11 读）写明命令型 hook 的默认 `timeout` 是 600 秒，没写上限。
- `--host` 的汇总里 Q9 两行是空的：脚本把"启动子 agent"那次 `Agent` 调用也认成了被测的命令（它的提示词里引用了那条命令）。上表按原始记录填，脚本已经改好。

**补量：真的 boundkeep**（2026-12-14，M6 手工验收，CLI 2.1.335 与 VS Code 扩展 2.1.346，`init --web-approval`；命令有没有执行看 PostToolUse，步骤和结果在 `docs/manual-acceptance-m6.md`）

| 问题 | 交互式 CLI | VS Code 扩展 |
|---|---|---|
| 它等一阵再回答 allow | 7 秒、2.5 秒：确认框消失，命令执行 | 46.6 秒：一样 |
| 它回答 deny | 8.5 秒：确认框消失，命令没有执行 | 4.5 秒：一样 |
| 使用者先在确认框里回答 | 批准马上算数，命令执行 | 一样 |
| 它等满 590 秒，什么都不输出就退出（`timeout` 600） | 等了 589.3 秒；确认框还在，使用者约 4 分钟后批准，命令执行 | 没有量 |

## 确认框里看得到 ask 的理由（2026-12-22，Windows 11，三个宿主，使用者肉眼观察；M8，规格 §16 第 28 条）

M8 的提醒写在 ask 的理由里，所以先要知道使用者看不看得到。做法：一次性文件夹 `E:\bk-ask-check`，项目级 settings 在 PreToolUse 上用 `Bash|PowerShell` 挂一个 hook，对每条 shell 命令一律回答 `ask`，理由约 250 个字符，最后一句就是 M8 计划第 1 节的那句 ipiscan 提醒。没有 boundkeep，没有常驻进程。hook 每次触发写一行日志，三个宿主各有记录。

| 宿主 | Claude Code | 权限模式 | 使用者看到的 |
|---|---|---|---|
| 交互式 CLI | 2.1.335 | `default` | 整句话 |
| VS Code 扩展 | 2.1.354 | `auto` | 整句话 |
| 桌面应用（`CLAUDE_CODE_ENTRYPOINT=claude-desktop`） | 2.1.354 | `auto` | 整句话 |

- 使用者的原话："三个都看到一整句话"。版本和模式由协调会话从会话记录里取。
- **和 M0（2.1.292）、M1（2.1.296）的结果不同**：那时两个宿主的确认框里都没有 hook 的理由。旧记录照旧留着，它们说的是那两个版本。是哪个版本变的没有查。官方文档（hooks 页，2026-12-21 读）写的是 "can be shown to the user in the permission prompt"。
- 没有记录的：是在默认视图里看到的还是展开之后；比约 250 个字符更长的理由显示得全不全。
- 未测：`bypassPermissions` 模式下弹不弹框，放进 M8 的手工验收（`docs/m8-plan.md` 第 7 节）。（2026-12-23 量了，见下面"M8 手工验收里量到的"。）日志里最后一次触发是 06:46:30，桌面应用的 `auto` 模式，没有一次触发是这个模式下的。
- 桌面应用第一次有了实测：PreToolUse 对 `PowerShell` 与 `Bash` 都触发，ask 会弹确认框。只有这一件事，不算支持（`docs/platforms.md`）。

## `Read` 交给 PostToolUse 的内容（2026-12-22，Claude Code 2.1.354，Windows 11，`claude -p`，Haiku 4.5；M8，规格 §16 第 29 到 32 条）

做法：`scripts/measure_read_hook.py` 在一次性目录里挂只记录事件的 hook，文档由脚本生成；宿主是 VS Code 扩展自带的 `claude.exe`，`permission_mode` 是 `default`。使用者在自己的终端运行，7 次会话约 0.397 美元。协调会话和我各从原始事件重算过一遍，和脚本的输出一致。每项一次观察，时间一项各 10 次。四个脱敏夹具在 `tests/fixtures/hook_events/windows/`（`PostToolUse__Read_part`、`PostToolUse__Read_token_cap`、`PostToolUse__Read_in_subagent`、`PostToolUseFailure__Read_too_big`）。

- **形状**和 2.1.291 的一样：`{type: "text", file: {filePath, content, numLines, startLine, totalLines}}`。`content` 不带行号，逐字等于磁盘上的那一段，也等于模型看到的（模型那边带行号）。末尾的换行算一行：300 行、以换行结尾的文件，`totalLines` 是 301。
- **读一部分**（`offset` 101、`limit` 50）：`startLine` 101，`numLines` 50，`totalLines` 仍是整个文件的。
- **没有 2000 行的上限**：2601 行、61582 个字符的文件整份交回。
- **超过 token 上限**（235181 字节，没给 `offset` / `limit`）：不报错，PostToolUse 照样触发，只交回前 1086 / 2300 行（110508 个字符），`file` 里多一个 `truncatedByTokenCap: true`。**所以"是不是只读了一部分"不能看 `tool_input`，要看 `startLine` 是不是大于 1、`numLines` 是不是小于 `totalLines`。**
- **超过 256 KB**（320 KB）：触发的是 PostToolUseFailure，没有正文。报错里说可以带 `allow_large: true` 再读，"读到上下文放得下为止"。带这个参数时正文能有多长没有量。
- **事件本身超过 256 KiB**（186268 个字符、大多是制表符的文件，JSON 里变成 368334 字节）：整个事件都到了 hook。boundkeep 的 hook 客户端只会转 `tool_response` 的长度（`hook_main._prepare_payload`）。
- **子 agent 的 `Read`**：事件带 `agent_id`、`agent_type`，`session_id` 和主会话相同。
- **PostToolUse 的 matcher 加上 `Read`**：从调用到结果的中位数由 52 毫秒变成 102 毫秒，每次多约 50 毫秒（各 10 次，按会话流里的时间戳算；脚本自己计时是 52 和 103）。
- 事件比 2.1.291 多两个顶层字段：`model`、`context_window`。

## M8 手工验收里量到的（2026-12-23，Windows 11，使用者操作，协调会话从会话记录与审计日志核对）

真的 boundkeep（`m8-content-scan` 的 `76ab13b`）装在一次性目录 `E:\bk-lab-m8`，模型 `int8`，模式 `enforce`。逐项结果在 `docs/manual-acceptance-m8.md`。这里只记宿主的行为。

| 宿主 | Claude Code | 权限模式 |
|---|---|---|
| 交互式 CLI（`cli`） | 2.1.335 | `default` |
| VS Code 扩展（`claude-vscode`） | 2.1.357（途中由 2.1.355 自动更新） | `default`（第一个会话里有一次调用是 `auto`） |
| 桌面应用 Code 标签（`claude-desktop`） | 2.1.355 | `auto`，另一个会话 `bypassPermissions` |

- **长的理由**（约 870 个字符）：终端里全部显示，不展开和展开后都看得到最后一句。VS Code 扩展与桌面应用把 hook 的理由放在一个约 9 行高、可以滚动的框里：不滚动只看得到前一半，滚动后完整。扩展的样式：`.hookReasonText` 是 `max-height: 6.75em`（新外观、面板不窄时 `12.4em`），`overflow-y: auto`。短的理由（二百三十多个字符）三处都全部看得到。规格修订 81 因此在理由开头加了一个标记。
- **桌面应用的 `auto` 模式**：hook 的 ask 弹确认框，由使用者回答（会话记录里是 `permissionDecision: {"decision":"accept","source":"user_temporary","grantScope":"once"}`，从 hook 回答到调用开始隔了 23 秒、46 秒）。和 2026-12-07 在 CLI 引擎里量到的一致：auto 的分类器不替使用者批准 hook 的 ask。
- **桌面应用的 `bypassPermissions` 模式**：会话记录的 `permissionMode` 与审计日志的 `permission_mode` 都是 `bypassPermissions`，时间对得上。同一条命令发了两次，hook 的 ask 两次都弹确认框；第一次使用者同意，命令执行；第二次拒绝，命令没有执行（`toolDenialBeforeRun: true, toolDenialByPerson: true`）。这个模式下本来就放行的调用（读一份文件）不弹框。
- **改已经发出的消息会换 `session_id`**（VS Code 扩展，看到两次）：改完之后来一个 `SessionStart`，`source` 是 `resume`，`session_id` 是新的；boundkeep 把污染来源记成 `inherited:resume`。桌面应用里一次普通的 resume 没有换编号（`source` 同样是 `resume`），和 E9 一致。所以 `source: resume` 分不出这两种。审计日志只记 `session_id`、`source`、`cwd`，那个事件里有没有上一个会话的编号这次看不到；已有的 `SessionStart` 夹具（`startup`、`resume`、`compact`、`clear`）里都没有这样的字段。
- **没有测**：终端与 VS Code 扩展里的 `auto`、`bypassPermissions`；桌面应用的默认模式（这台电脑上新会话实际是 `auto`）；终端与桌面应用里改消息。
- 每项一到两次观察，版本如上表；不算对桌面应用的支持（`docs/platforms.md`）。

## 与官方文档的差异

没有矛盾。文档没写或措辞不同的：deny JSON 配退出码 1 仍被执行；旧式 `decision: block` 仍被接受；`-p` 下项目 `permissions.allow` 被忽略；Git 装在非标准路径时 Claude Code 不自动发现 Git Bash；盘符大小写在同一会话里不稳定；VS Code 扩展的 payload 多 `scratchpad_dir` 与 `effort`。

## 界面操作结果（2026-10-06，VS Code 扩展，`acceptEdits` 模式）

按 `E:\bk-lab\README_VSCODE_UI.md` 做了：六条标记命令（两次，第二次在 `/clear` 之后）、`/clear`、打开从未打开过的目录。你的回答与日志对得上的部分已写进 E6、E9、E23。当时没能确认、之后重测过的（ask 确认框不显示 hook 的理由；执行时没有控制台窗口）见 E6 一节；仍没能确认的：未信任目录里工具类 hook 是否运行（没有对话框可拒绝，也没发消息）。

## 对设计的影响汇总

1. 规格 §10 的降级设计成立；客户端 I/O、总预算、最外层异常捕获、合法 JSON 输出都是硬要求（E6、E18）。
2. `emit_allow` 默认关闭是对的；Claude Code 自己的 ask / deny 规则是上限（E11）。
3. `ConfigChange` hook 是 `protect-guard-config` 之外的第二道防线，`doctor` 补会话前就存在的 `disableAllHooks`（E12）。
4. exec 写法默认 `python.exe -I -S <脚本>`；`init` 与 `doctor` 要按 exec 形式原样启动并校验输出（E6、E10、E16）。
5. normalize 要按工具取路径字段，盘符比较不区分大小写（E3、E17）。
6. PowerShell AST 方案在约束语言模式下降级为灰色（E20）。
7. hook 出错、超时、崩溃时 VS Code 界面完全没有提示，用户自己也看不出闸门失效；`init` 自检与 `doctor` 是唯一的发现手段（E6）。
8. 任务意图要从 `UserPromptSubmit` 的 `prompt` 里剥离 `<ide_*>` 块（含选中的文件内容）并把 `<pasted_content>` 当不可信文本（E3）。
