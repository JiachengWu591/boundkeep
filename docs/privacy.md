# 隐私：什么离开本机，什么留在本机

> 状态：2026-10-30（M3a）；2026-12-04 加了第 1b 节（M3b，DeepSeek 的条款链接）；2026-12-08 加了第 1c 节（怎样关掉 LLM 审计，发布准备）。boundkeep 默认**不配置任何 LLM 后端**（`llm_audit.backend: none`），这时没有任何数据离开本机。实测过的真实服务只有一个：DeepSeek `deepseek-flash`（M3b，2026-12-05，`docs/llm-backends.md`）。这里不替任何厂商的数据保留与训练条款做承诺：配置一个后端之前，请自己读那家服务的条款。哪些后端实测过、版本与结论，M3b 起记在 `docs/llm-backends.md`。

## 1. 发给 LLM 后端的内容（只在配置了后端时，只对规则判不了的动作）

唯一的发送出口是 `src/boundkeep/audit/send_gate.py`：先按字段白名单取值，再整体脱敏；序列化之后再脱敏一遍，结果有任何不同就不发。一次请求的用户消息是一个 JSON 对象：

| 字段 | 内容 |
|---|---|
| `task_intent` | 用户最近几条提示（`llm_audit.intent_prompts`，默认 3），每条最多 `intent_chars` 字（默认 300）。宿主拼进提示的 `<ide_opened_file>`、`<ide_selection>`（含选中的文件内容）等块整段去掉；用户粘贴的文字（`<pasted_content>`）不取，只留"粘贴了 N 个字符"的标记；先脱敏再截断。`send_task_intent: false` 时这个字段是 `null` |
| `tool` | 工具名（`Bash`、`PowerShell`、`Write`、`mcp__服务__工具` ……） |
| `command` | 只有 Bash、PowerShell 的调用才有（规格修订 30，2026-11-14）：这次调用的命令全文，包括注释，一字不改，只把主目录写成 `~`。主目录的替换是尽力而为（规格修订 31 到 35）：认 `C:\Users\<名字>`、`C:/Users/<名字>`、`C:\\Users\\<名字>`、`/c/Users/<名字>`、`/mnt/c/Users/<名字>`、`/cygdrive/c/Users/<名字>` 几种写法（UNC 的主目录认 `\\server\share\<名字>` 和 `//server/share/<名字>`），后面是路径分隔符、空白、引号、行尾这类边界时才换（规则层读成路径的词和选项后面的路径，只认分隔符、`:`、`,`、`;`、盘符写法的单个尾随点和行尾）；环境变量展开之后的值、URL 编码、拆开再拼起来的、8.3 短名、`\\?\UNC\…`、混用分隔符等写法不换，其中的用户名会随请求发出。原因是脚本读得到自己的全文（Claude Code 把它留在 `$__claudeCodeScript`、`$BASH_EXECUTION_STRING` 里），注释和不在任何命令里的文字也可能被拿去当路径或代码，模型必须看得到 |
| `actions` | 每个简单命令一项：程序名、子命令、选项、命令的词（主目录写成 `~`）、路径（项目内写成 `<project>/…`，主目录下写成 `~/…`，附访问方式与是否在项目内；用守护进程的环境展开过变量的路径按原文，如 `$GITHUB_TOKEN/x`；PowerShell 的 `Set-Location $env:名字`、Bash 的 `cd $HOME/…`、`cd $PWD/…` 之后的相对路径也按原文，通配符在其中匹配到的文件连同它们经过链接在盘上的样子都不发，修订 37、38；这个标记只在一次调用之内，修订 38）、主机名、风险标签、包装器、规则判不了的原因 |
| `cwd_inside_project`、`tainted`、`taint_sources`、`read_untrusted` | 工作目录是否在项目内；会话是否刚读过不可信内容，以及来源**工具名**（不含内容） |

**不发**：文件内容（`Write` 的 `content`、`Edit` 的新旧文本）、工具输出（`tool_response`）、工作目录、`session_id`、`transcript_path`、环境变量、hook 事件里白名单之外的任何字段。原始命令行在修订 30 之前不发，现在作为 `command` 发送（见上表）。

**不发的情形**：动作太多、词太多或太长、命令全文超过 4000 字符、请求超过 16000 字符、词、路径或命令全文里有不可打印的字符（控制字符、格式字符、私用区、未分配的码位、ASCII 空格以外的空白；制表符、回车、换行除外）、shell 命令的全文或任何一个词经过脱敏会变（带着像秘密的文字：这样的命令整条不发，而不是把脱敏过的全文发出去，修订 30）、秘密要几个词连起来才看得出（`--password X`、`curl -u user:pw`）、序列化后再脱敏一遍会变、请求里出现守护进程环境里名字像秘密（KEY、TOKEN、SECRET、PASSW、CREDENTIAL、AUTH、COOKIE）的变量的值（至少 8 个字符，不分大小写，含 API 密钥本身；原样的写法和 JSON 转义之后的写法都找，修订 36；值两头有空白的，去掉之后也找，修订 37；交给程序自己解释的转义（`printf '\x22'`、语言字符串里的 `\"`）、改了形的路径、任务意图里改了形的（控制字符存成空格、截断）、值两头是 BOM 或零宽空格的（修订 38）找不到）时，什么都不发，直接按 `on_failure` 处理；调用没有被完整分析时（解析器的预算用完、内部错误等）也不发，直接 ask（`docs/threat-model.md`）。调用里有请求装不下的代码或参数时同样不发、直接 ask：here-document 与 here-string 的正文、`NAME=value` 赋值的值、PowerShell 管道进解释器的字符串与赋值、MCP 调用（它的参数从来不发，所以 MCP 调用整个不送审；M3a 的 X1 审查 F3、F4）。

**系统提示词**固定在 `src/boundkeep/audit/prompts/audit_system.md`，不含任何用户数据；它的版本与哈希写进每条审计记录。

**脱敏是尽力而为**（规格 §11）：`sk-*`、`AKIA*`、`ghp_*`、私钥块、`Bearer *`、名字里有 KEY / TOKEN / SECRET / PASSWORD 的赋值（含 PowerShell 与 cmd 的写法）等形态会被替换为 `[REDACTED]`（修订 30 起，这些形态出现在 shell 命令里时整条不发）；脱敏器认得的"选项 + 值"写法（`--password X`、`curl -u user:pw`）整条命令不发；不带任何可识别形态的口令（一个裸的位置参数）认不出来。所以发送内容先走白名单，不只靠脱敏。

**密钥**：只从 `api_key_env` 指定的环境变量（默认 `BOUNDKEEP_LLM_API_KEY`）读，每次调用时读，只放在 `Authorization` 请求头里；不写进策略、日志、缓存、会话状态、错误信息或报告。boundkeep 不读 `ANTHROPIC_API_KEY`。

### 1a. 用一句话加规则（`boundkeep policy add`，M4，规格修订 44）

只在你自己运行 `boundkeep policy add` 时才发，每次一个请求，经同一个发送出口（`gate_policy_request`）。用户消息只有：你那句话（不超过 2000 字，主目录写成 `~`，规则同上表 `command` 的替换）、当前策略的规则 id 列表、一个格式标记。不发策略的其他内容（规则的内容、受信任的项目、设置），不发文件内容、审计日志或会话状态。那句话经过脱敏会变（看起来带着秘密），或者带着守护进程环境里秘密变量的值时，什么都不发。系统提示词固定在 `src/boundkeep/compiler/prompts/propose.md`，带版本与哈希。`policy prompt` 与 `policy check` 不联网（`docs/policy-nl.md`）。

### 1b. 按后端：DeepSeek（M3b，2026-12-04 核对）

配置了 `openai_compatible`、`base_url: https://api.deepseek.com` 时，上面这些内容发往 DeepSeek 的服务。它的隐私政策写明，服务由 Hangzhou DeepSeek Artificial Intelligence Co., Ltd. 提供与控制，注册地在中国。数据怎样保留、会不会用于训练，以它自己的条款为准，这里不转述，也不替它做承诺；配置之前请自己读：

- 隐私政策：<https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html>（页面写的最后更新：2026-02-10）
- 开放平台服务条款：<https://cdn.deepseek.com/policies/en-US/deepseek-open-platform-terms-of-service.html>（2026-04-22 发布，2026-04-29 生效）
- 总的使用条款：<https://cdn.deepseek.com/policies/en-US/deepseek-terms-of-use.html>

M3b 的评测（`eval/run_eval.py --llm-config`）把评测集里送审的灰色样本按同样的出口发出去：合成的样本，加上 6 次来自使用者自己会话的正常样本（导入时已脱敏，使用者确认过，也同意了发送）。哪些实测过、哪个版本，见 `docs/llm-backends.md`。

### 1c. 怎样关掉 LLM 审计

- 默认就是关着的：`boundkeep init` 写下的默认策略是 `llm_audit.backend: none`，什么都不发。
- 配置过后端、想关掉：在你自己的终端里编辑 `~/.boundkeep/policy.yaml`，把 `llm_audit` 下的 `backend` 改回 `none`（或者删掉整个 `llm_audit` 块）。常驻进程在下一个工具调用时发现策略文件变了，重新加载，之后灰色的调用直接问你，不再送审。agent 改不了这个文件（`protect-guard-config`）。
- 只是取消环境变量 `BOUNDKEEP_LLM_API_KEY` 也不会发出请求（没有密钥时适配器不发送），但每个灰色调用都会按 `on_failure` 处理并在日志里记一次失败；要关掉就改策略。
- 用一句话加规则（`boundkeep policy add`）用同一个后端设置；离线的 `boundkeep policy prompt` / `check` 不联网。
- 关掉之后，已经发出去的请求不会因此从服务方那里删除，按那家服务的条款处理。

## 2. 留在本机的内容（`~/.boundkeep/`，只有当前用户能读）

| 文件 | 内容 | 保留 |
|---|---|---|
| `logs/audit.jsonl` | 每个事件一条：判决、命中的规则、shell 命令（脱敏、截断）、工具名、会话 id；规格修订 65 起，其他工具另记它对什么做（`target`：文件工具的路径、`Glob` / `Grep` 的模式与目录、`WebFetch` 的网址、`WebSearch` 的搜索词，每个值先截到 8192 字、脱敏，再截到至多 512 字（修订 66 起；修订 65 是整段脱敏）；不记写入的内容与 MCP 调用的参数），`audit-only` 模式下另记 `would_be_by`（`enforce` 会由哪一层定，只是规则 id 或层的名字）；提示词只记长度；M3a 起另有污染状态（是否被污染、来源工具名），以及 LLM 审计的摘要（后端、模型、提示词版本、是否命中缓存、结果、token 数、模型写的理由，清洗并截断到 300 / 200 字；规格修订 60 起另有响应里的模型名与 `system_fingerprint`，只收短的纯字符，失败的请求也记尝试次数与 token） | 5 MiB 轮转，保留 5 份；`boundkeep log --purge` 删除 |
| `session.sqlite`（及 `-wal`、`-shm`） | 每个会话：首次与最近出现的时间（修订 8 起，会话一开始就记一行，SessionStart）、上次污染来源调用之后被批准并执行了的污染询问的次数、来源名（最多 16 个：工具名，`shell-network:<程序名>`，`inherited:<SessionStart 的 source>`，或漏记 SessionStart 时的 `inherited:unknown`）、还在等 PostToolUse 的污染询问的 `tool_use_id`（每个会话最多 64 个，修订 8）；LLM 审计没有放行的调用（规格修订 61，只在配置了后端、`enforce` 下才有）：每次一条，记灰色动作的程序名（最多 8 个，或 `tool:<工具名>`）、询问的 `tool_use_id` 与时间，每个会话最多 64 条，不含命令文字与参数；**只在配置了 LLM 后端且 `send_task_intent` 为 true 时**，另存最近几条任务意图（与上面发送的是同一份文字）。另有项目上的标记（规格修订 7、8）：读过不可信内容的会话写过的位置，即项目目录的路径，写到项目之外时那个文件的路径，或开发工具配置文件所在目录的路径（最多 1000 个），以及标记的时间、来源名与打标记的调用的类别（固定的三个词：`write`、`hidden-write`、`run`；规格修订 9）；不含文件内容，不含命令行 | 30 天没有活动的会话删除（连同它的待确认询问与审计没有放行的记录）；最多 5000 个会话；`boundkeep log --purge` 同时删除所有任务意图（污染标记保留：删掉它会让已读过不可信内容的会话变回"干净"）；项目上的标记不随清理与 `--purge` 删除，只由 `boundkeep taint clear` 删除（`boundkeep taint list` 查看）；库开着 `secure_delete`，删除之后截断 WAL，删掉的文字不留在文件的旧页里 |
| `console.key` | 网页控制台（`boundkeep web --control`，M6）和常驻进程说话用的密钥，64 个十六进制字符；agent 读它一律拒绝 | 常驻进程每次启动换新的，正常停止时删掉 |
| `logs/serve.log`（及 `.1`） | 在后台运行的常驻进程（`boundkeep app` 启动的，0.3.0 起）报告的话和 Python 的出错信息。自己报告的话先脱敏；Python 的出错堆栈不脱敏，里面是代码位置和异常的文字 | 满 256 KiB 换一次，留一个旧的；一次运行最多写 256 KiB |
| `shortcuts.json` | `boundkeep app --shortcut` 建的图标：路径和内容的 SHA-256 | 卸掉最后一处安装时删掉 |
| `browser/` | 页面窗口用的浏览器资料目录（`boundkeep app`，0.3.0 起）。是隐私窗口，实测里面找不到登录链接和端口号 | 用完就删，当时删不掉的下次打开时再删 |
| `missed/` | 常驻进程停着或者忙不过来时，它没看到的工具调用：会话 id、工具名、工作目录、项目目录，写文件的工具另有文件路径。不记命令、内容和网址（0.3.0 起） | 常驻进程下次启动时读进来就删；最多 500 个小文件 |
| `policy.yaml.lock` | 空文件，boundkeep 写策略文件时锁住它，免得两个命令同时写（M6） | 一直留着，可以在没有 boundkeep 命令运行时删 |
| `policy-history/` | `boundkeep policy` 每次写入或撤销之前的策略文件副本（最近 20 份），以及 `index.jsonl`（时间、操作、来源、前后的 SHA-256、新增的规则 id、策略文件路径）；M4 | 只保留最近 20 份副本；不随 `--purge` 删除 |
| 内存（只在策略打开 `content_scan` 时，规格修订 78） | 等着扫描的说明文档的正文（最多 32 份、合计 200 万个字符）；最近 256 份的分数，键是正文的 SHA-256；每个会话还没告诉你的检出（路径、行号、分数）和已经问过几次，最多 512 个会话 | 正文扫完就丢；其余在常驻进程退出、或关掉 `content_scan` 时消失 |
| 内存 | LLM 结论的缓存（键是发送内容的哈希） | `cache_ttl_s`（默认 600 秒），守护进程退出即消失 |
| 内存（只在网页控制台解锁期间，M6） | boundkeep 问了、可以在网页上回答的调用的**原文**（完整的输入，没有脱敏：脱敏会改变的根本不放上网页），最多 64 条 | 调用执行了、有了新的提示、控制台锁住或关掉就删，最久 10 分钟 |

没有后端时，`session.sqlite` 里只有工具名与程序名、计数与项目上的标记（路径）。项目上的标记从不发给 LLM 后端。

### 2a. 内容扫描打开时（`content_scan`，规格修订 78，默认关闭）

- **打开以后，agent 每次用 `Read` 读文件都会运行一次 hook**，Claude Code 把文件内容交给它。文件名不是说明文档的（`.md`、`.rst`、`.txt`、`README` 以外的），内容在 hook 进程里就丢掉，不交给常驻进程。
- 说明文档的正文从 hook 经只有当前用户能用的管道到常驻进程，再经管道到扫描它的子进程。**只在内存里**：不写进日志、`serve.log`、会话库和任何别的文件，也不进发给 LLM 的请求。
- 审计日志每份记一条 `scan`：文件路径（脱敏、截断）、结果、分数、行号、块数、用时、判断时没能停住的原因、扫描为判断停了多少毫秒，没有扫描时记原因。不记正文，也不记正文的哈希。
- 扫描的子进程不联网：环境变量是一份固定的名单（没有任何密钥和令牌），并且设了 `HF_HUB_OFFLINE=1`。模型由你自己用 ipiscan 的命令下载，boundkeep 不下载。
- 提醒里的路径和分数会出现在 Claude Code 的确认框里，也会写进这次询问的审计记录。Claude Code 怎样保存自己的会话记录不归 boundkeep 管。

## 3. 页面（`boundkeep web`、`boundkeep app`）

它只在本机读 `logs/audit.jsonl` 与轮转出去的文件；首页（0.3.0 起）另外读安装记录、Claude Code 的设置、策略文件和图标，并问一次常驻进程，只显示结论，不显示文件内容。它不写任何文件，不连外网，不发遥测；页面的脚本与样式随包分发，不从外部地址加载。它只绑定 `127.0.0.1`（`--unsafe-bind` 例外，会打印警告），要用终端里打印的一次性链接登录。记录在交给页面之前再过一遍脱敏。安全设计见 `docs/web.md`。

带 `--control` 时（M6，默认不带）它另外经本机管道连常驻进程，并能改 `policy.yaml`。待回答的问题只在内存里，从常驻进程经 `127.0.0.1` 到你的浏览器，不落盘，不记进日志：审计日志里的 `approval` 事件只有会话 id、工具名、`tool_use_id`、输入的 SHA-256、结果和等待的时间。策略页的"一句话"和 `boundkeep policy add` 发的是同一份东西（第 1a 节），发之前先显示，点了才发；后端密钥只在运行它的那个进程的环境里，不给页面。
