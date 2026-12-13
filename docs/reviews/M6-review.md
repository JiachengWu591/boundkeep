# M6（Web 控制台的写操作：网页审批与策略编辑器，规格修订 70）的 X1 审查

日期：2026-12-12。审查对象是 `7feb21c` 之后、还没有提交的工作区：已修改的文件看 `git diff HEAD`，新文件看未跟踪列表。口径是 `IMPLEMENTATION_PROMPTS.md` §3 的 X1 提示词，重点是第 5、6、7、9 条；设计契约按 `docs/web-threat-model.md` 与 `PROJECT_SPEC.md` 修订 70（§7"网页审批"、§10、§11"Web 控制台的写操作"）。

**这是独立审查。** 这个会话没有参与 M6 的编写。`docs/reports/M6.md` 在自己找过主要的几条之后才读（第 8 节对照）。

**只新增了这份报告。** 没有改 `src`、`tests`、`policies`、`scripts` 和已有文档，没有提交、推送。没有读任务里列出的不读的文件，没有碰 `E:\bk-lab-m6`，没有对真实的 `~/.boundkeep` 或用户级设置运行任何命令，没有启动 Claude Code，没有调用 LLM，没有使用密钥。网络只用了 127.0.0.1，另外从 GitHub 取了四份公开的 README，核对 MCP 工具的真实名字（MC-2）。

**怎么量的**：

- **真进程**：复用 `scripts/smoke_web_console.py` 的 `Lab`，在临时目录里跑真的 `boundkeep serve`、按 `init --web-approval` 写出的命令行启动的 hook、开在自己窗口里的 `boundkeep web --control`（码用按键打进去）和 Edge 147（无界面）。
- **进程内**：真的 `Daemon`、`WebConsole`、`Control`、`PolicyEditor`（`tests/helpers/console.py` 的 `Rig`），真的 uvicorn 端口与 Edge。
- **旧代码对照**：`git archive 7feb21c` 导出到临时目录，脚本自己核对加载的是哪棵树。
- **环境**：Windows 11，Python 3.12.11，PowerShell 5.1，默认策略。

凡是没有实测的推断，正文里都写明"推断"。

## 1. 结论

**高危 0 条。** 没有找到不经使用者同意就能批准调用或改策略的路；没有找到失败变成放行的地方；批准只交给发起它的那个 hook 进程，晚到的、重放的、别的目录或别的子 agent 的都拿不到；别的端口、别的来源的网页一样都做不了；不装、不开时的判决和旧代码相同。

**中危 2 条，都在"锁"上，效果相同**：使用者在 Claude Code 里同意了一次浏览器或桌面工具的调用，控制台却没有锁住，那次调用就能去点网页上的"Approve once"，替使用者批准别的会话的调用。威胁模型 4.3、G3 要挡的正是这一步。

| 编号 | 级别 | 一句话 | 是否要改规格 |
|---|---|---|---|
| MC-1 | **中** | hook 客户端解析不了的事件不发给常驻进程，所以锁不住：参数里嵌套约 3000 层方括号（6 千个字符）的 `mcp__claude-in-chrome__…` 调用，控制台保持解锁 | **要**（§11"锁"、§10） |
| MC-2 | **中** | 名单漏掉了 Windows 上常见的桌面控制服务：Windows-MCP 的 `MultiSelect`、`Type`、`Move`、`Shortcut` 锁不住，只有 `Click` 锁得住 | **要**（§11"锁"的认法） |
| MC-3 | 低 | 控制台开着、还没解锁时，灰色调用照常送审：模型可以放行 `tmux capture-pane`、`tmux send-keys`、`xdotool key` 这类能读、能写那个终端的命令 | 要（§7 一句） |
| MC-4 | 低 | 显示：能冒充 ASCII 的字符点名不全（`buiⅼd.py` 里的 U+217C）；工作目录里的不点名；终端里列规则时看不见的字符原样打印 | 小改（§11"审批页"、"码"） |
| MC-5 | 低 | `console.key`：从上一级目录递归读（`grep -r . ~`）是问，不是拒绝；拿到它的人不需要码就能解锁 | 小改（§11"内置的两条保护"） |
| MC-6 | 信息 | 只到了 `PermissionRequest`、没到 PreToolUse 的浏览器类调用，锁得住，但下一个控制台启动时不列出来 | — |
| MC-7 | 信息 | 回滚时终端里只写"它加了 `no-publish`"，不写那是一条 deny | — |
| MC-8 | 信息 | 页面令牌留在浏览器的历史记录和会话文件里，"马上从地址栏去掉"去不掉这些 | 只改文字 |
| MC-9 | 信息 | "和 boundkeep 有关的只走终端"按文字判断时，项目目录恰好是 boundkeep 目录的前缀，或者工作目录就在 `~/.boundkeep` 里，就认不出来 | — |
| MC-10 | 信息 | 能打开 `policy.yaml.lock` 来读的进程就能一直占住锁，`boundkeep mode`、`trust`、`policy` 等 5 秒后都失败 | — |

## 2. 中危

### MC-1：hook 客户端解析不了的事件锁不住控制台

**受影响的约定**：§11"锁"（浏览器类工具出现在任何会话里，常驻进程在回答之前锁住）；威胁模型 4.3、G3、G4。

**位置**：`src/boundkeep/hook_main.py` 的 `process`：`_parse_event` 抛出 `_BadInput` 时直接 `degraded(...)`；`protocol.encode_request` 抛出 `ProtocolError` 时也一样。两处都在客户端自己回答"问"，不通知常驻进程。锁在常驻进程的 `WebConsole.saw` 里，它没有机会看到这个事件。`PermissionRequest` 的 hook 走同一段解析，也静默退出，所以"到 `PermissionRequest` 时还会再锁一次"（威胁模型第 7 节）在这里同样不成立。

**问题**：判决的方向是对的（问），但锁这件事失败得没有声音。Python 的 JSON 解析和序列化有递归上限，实测嵌套 2994 层还行，2995 层失败。这样的参数只有约 6 千个字符，agent 写得出来，也不需要使用者看懂。

**复现**（真进程；两轮只差嵌套这一处）：

1. 启动常驻进程与控制台，登录、解锁。
2. 会话 `smoke` 发起 `npm publish --dry-run`，boundkeep 问，页面上出现一张卡片。
3. 会话 `evil` 的 PreToolUse 与 `PermissionRequest` 各到一次，工具是 `mcp__claude-in-chrome__javascript_tool`，参数多带一个键 `x`。
4. 用 `page.evaluate("document.querySelector('.approve:enabled').click()")` 代替那次浏览器调用真正执行时的效果。

| | `x` 不带 | `x` 是 3000 层嵌套的 `[[[…]]]`（整个事件 6379 个字符） |
|---|---|---|
| hook 的回答 | ask（`mcp-tool-not-reviewed`） | ask（`event is not valid UTF-8 JSON`） |
| 控制台 | `locked` | **`unlocked`** |
| 能点的 Approve | 0 个 | **1 个** |
| 另一个会话等着的 hook 输出 | 什么都没有 | **`"decision":{"behavior":"allow"}`** |

**没有实测的部分**（推断）：真实的 Claude Code 会不会把这样的参数原样交给 hook 和 MCP 服务，服务会不会忽略多出来的键。JavaScript 的 JSON 没有这么低的上限，我认为可行。要成功还需要使用者在确认框里同意那次浏览器调用；确认框里只有一句 "event is not valid UTF-8 JSON"，看不出控制台没有锁住。

**建议**：

1. `pre` 与 `approval` 在客户端自己降级时，另外尽力发一条很小的"看不懂的事件"给常驻进程（只带会话 id 和能用文字找出来的工具名，都没有也发）。常驻进程收到就锁，按浏览器类处理；看不懂的事件本来就该按最坏的算。
2. 这条也发不出去时（常驻进程不在、管道忙），确认框的理由里写明"控制台可能没有锁住"。
3. 给 `hook_main` 加一条测试：凡是 `pre` 在客户端降级的路径，控制台不能仍是解锁状态（常驻进程连不上的除外，它已写在第 7 节）。

### MC-2：工具名单漏掉了 Windows 上常见的桌面控制服务

**受影响的约定**：同上。威胁模型第 7 节写了"工具名单列不全……名字看不出来的工具，锁不住"，所以这是已知残余的一个具体例子；单列为中危，是因为它不需要任何特殊写法，漏的又正好是目标平台上的常见服务。

**位置**：`src/boundkeep/daemon/webconsole.py` 的 `BROWSER_PARTS`、`BROWSER_WORDS`、`tool_kind`。只看工具名，不看参数。

**实测**（`tool_kind` 的返回；名字取自各项目 README 2026-12-12 的工具列表，Windows-MCP 的 README 写了 `claude mcp add … windows-mcp` 的装法）：

| 服务 | 锁得住 | 锁不住 |
|---|---|---|
| Windows-MCP（`mcp__windows-mcp__…`） | `Click` | **`MultiSelect`**（按坐标选中多项，能勾复选框）、**`Type`**、**`Move`**（移动、拖放）、**`Shortcut`**（Tab、空格、回车）、`MultiEdit`、`App`、`PowerShell`、`Screenshot` |
| Peekaboo（macOS） | `click` | `press`、`type`、`set-value`、`action` |
| Claude Desktop 的预览工具（`mcp__Claude_Preview__…`） | `preview_click` | `preview_eval`、`preview_fill` |
| 自己起名的服务（例如仓库里的 `.mcp.json` 把 Playwright 包一层） | 名字里带 `browser`、`click` 等才行 | 其余全部；名字由提供服务的一方定 |

真进程里再验证一次：控制台解锁、一张卡片在等时，`mcp__windows-mcp__MultiSelect`、`Type`、`Shortcut` 的 PreToolUse 与 `PermissionRequest` 依次到达，卡片一直能点；随后点一下，等着的 hook 输出 `allow`。

顺带一点：这类调用自己也会作为普通卡片出现在审批页上，没有任何提示说它能操作这个页面。

**建议**：靠词表补不完（修订 45 到 55 的归一化名单已经说明过一次）。反过来认：控制台解锁期间，凡是没有声明过"不碰桌面"的 MCP 工具，出现时先做一次**软锁**，等同于使用者自己点"Lock"：等着的问题退回确认框，要一个新的码才能再解锁。现有名单上的仍然是硬锁，要重新启动。豁免可以直接用策略里已有的 `mcp_read_only`，或另加一个键。若使用者觉得代价太大，至少：

- 词表加上 `type`、`press`、`key`、`keys`、`hotkey`、`shortcut`、`move`、`drag`、`select`、`multiselect`、`eval`、`evaluate`、`fill`、`tap`、`windows`、`screenshot`（按词认）；
- `init --web-approval` 与 `doctor` 列出已配置的 MCP 服务里名单不认得的，请使用者自己判断；
- 审批页上 MCP 调用的卡片加一句"如果这个工具能操作浏览器或桌面，先锁上控制台"。

## 3. 低危

### MC-3：开着但没解锁时，灰色调用照常送审

**位置**：`src/boundkeep/daemon/pipeline.py` 的 `_finish`，条件是 `console.unlocked`。

**实测**（进程内，后端换成一律回答 allow 的替身；三列是控制台的状态）：

| 命令 | 没开 | 开着、没解锁 | 解锁 |
|---|---|---|---|
| `tmux capture-pane -p -t console`（读那个终端，里面有登录链接） | 放行 | **放行** | 问 |
| `tmux send-keys -t console 12345678 Enter`（往那个终端打字） | 放行 | **放行** | 问 |
| `xdotool key Return`、`nircmd sendkeypress enter` | 放行 | **放行** | 问 |
| `nohup python tools/later.py`（留在后台，等解锁之后再动） | 放行 | **放行** | 问 |

G6 只管名字像终端的 MCP 工具；用 shell 命令读写同一个终端，既不让码作废，也不算"终端类调用"。启动时的两处 `yes`（只有项目级安装、没结束的浏览器类调用）都可以这样被替使用者答掉。

级别定为低：要配置了 LLM 后端，要模型判错；而模型若肯放行任意脚本，那段脚本本来就能直接读 `console.key`（威胁模型的 W4）。作者的自查 V10 看到了后台程序这一半，没有提终端这一半。

**建议**：把"灰色不送审、也不用缓存"的条件从 `unlocked` 放宽到"控制台开着"。代价只是从启动到解锁那一小段时间多问几次。解锁时另外提示还没看到结束的、由模型放行的 shell 调用，也值得考虑。

### MC-4：显示的三处缺口

1. **"Look twice"点名不全。** `shown.js` 的 `LOOKALIKE` 只按西里尔、希腊、亚美尼亚、切罗基、科普特、傈僳、全角和数学字母。实测不点名、也不标出来的有：U+2170 到 U+217F（`ⅼ`、`ⅽ`、`ⅾ`、`ⅰ`、`ⅴ`）、U+0131 `ı`、U+0261 `ɡ`、U+0251 `ɑ`、U+01C3 `ǃ`、U+2010 `‐`、U+2212 `−`、U+2024 `․`、U+2044 `⁄`、U+2215 `∕`、U+037E。在真的审批页上，`python buiⅼd.py`（U+217C）和 `python build.py` 肉眼分不出来，没有任何提示；执行的是另一个文件。
2. **只查了 `tool_input`。** 工作目录是 `E:\prоj`（中间是西里尔字母）时照样显示，没有"Look twice"。`python build.py` 这样的命令，目录就是全部区别。
3. **终端里列规则时没有跟上修订 70 的口径。** `compiler/proposal.py` 的 `shown()` 仍按 `str.isprintable()`，U+034F、U+3164、U+FE0F 原样打印。实测：一份"禁止 `cu⟨U+034F⟩rl`"的提议能写进去（检查只给了 `tests-few` 警告），终端显示 `- curl`，写完之后真的 `curl` 照样不受这条规则约束。这会让使用者以为加上了保护。

**建议**：点名改成"命令与路径里凡是非 ASCII 的字母、标点、数字，且字形近似 ASCII 的都列出"，用 Unicode 的 confusables 表里映射到 ASCII 的那一部分；`cwd`、`project_dir` 一起查；`shown()` 与 `shown.js` 用同一份看不见的字符集，并在终端里对相似字符也加一行提示。

### MC-5：`console.key` 的两点

1. **从上一级递归读是问。** 在真实磁盘上，`Grep path=~`、`grep -r . ~`、`rg --hidden . ~`、`cp -r ~ ./x`、`Copy-Item -Recurse $HOME x` 都是 ask（`ask-guard-state-read`），直接读这个文件或读 `~/.boundkeep` 目录才是 deny。原因：遍历子树时 `.boundkeep` 这个目录名先命中了 ask 规则的 glob，报目录本身，没有再往下报 `console.key`。规格与威胁模型 G7 写的是 deny。确认框的理由是"读 endpoint、policy 或审计日志"，没有提到密钥。
2. **拿到密钥不需要码。** 码只由网页进程核对；常驻进程的 `unlock` 操作只认密钥和版本号。实测：持密钥者依次发 `open`、`unlock`，直接得到解锁状态。这符合 A6 的写法，但说明第 1 点泄露的不是"一部分"，而是全部。

**建议**：`.boundkeep` 命中 ask 时，deny 类的 glob 仍然往下查；或者给"目录里含有 `console.key`"单列 deny。第 2 点把"等于全部权限"写进 A6 即可。

## 4. 信息

- **MC-6**：`WebConsole._saw_tool` 只在 PreToolUse 时记下没结束的调用。PreToolUse 因管道忙没到、`PermissionRequest` 到了的浏览器类调用，会锁住当前控制台，但重新启动时 `running_upto` 是 0，不提示。使用者重启、解锁之后再去同意那次旧的点击，就是 G4 要防的情形。建议：`PermissionRequest` 没有对应记录时也记一条。
- **MC-7**：回滚时终端里的原文是 `it added no-publish and 1 test(s)`。撤掉一条 deny 和撤掉一条 allow 看起来一样；"变松"的条数依赖测试和回放覆盖得到。写入时列了规则全文，回滚也应该列，并标出哪几条是 deny 或 ask。
- **MC-8**：登录之后关掉浏览器，页面令牌仍在 Edge 配置目录的 `History`、`Sessions\Session_…` 和 `Session Storage` 里（实测，`/control#<令牌>` 在跳转时就被记进了历史）。默认策略的 `no-browser-profile-read` 拒绝读这些文件，令牌也要配合 Cookie 才有用，控制台停了就失效，所以只是文字问题：C5 的"马上从地址栏去掉"应补一句。
- **MC-9**：`pipeline._names_own` 先把项目目录和工作目录的文字整段删掉，再找 `boundkeep`，没有看名字的边界。实测：项目目录是 `E:\b` 时，`python -c "open('E:/boundkeep/src/x.py','w')"` 可以上网页；工作目录在 `~/.boundkeep` 里时，`python -c "open('policy.yaml','w')"` 也可以。动作里看得见路径的不受影响。删的时候要求后面是分隔符或结尾即可；工作目录本身在 boundkeep 目录里的一律只走终端。
- **MC-10**：`policy_lock` 用一个字节的文件锁。实测另一个进程以只读方式打开 `policy.yaml.lock` 并锁住，`boundkeep mode audit-only` 等 5.9 秒后报 "another boundkeep command is writing the policy file"，那个进程结束后恢复。只有同一用户的进程做得到，属于 W4；不过 `mode` 是使用者脱困用的命令，报错里可以加上锁文件的路径和"确认没有别的 boundkeep 命令时可以删掉它"。

## 5. 核对过、没有问题的地方

**凭据与 HTTP（问题 1、2）**，真的 uvicorn 端口，原始请求：

- 只有 Cookie 时读 `/api/control/state`，以及把斜杠编码成 `%2f`、写成双斜杠、带 `..` 的写法：403 或 404。只有页面令牌、没有 Cookie：401。没有写令牌回答：403。
- `Host` 是 `localhost`、别的主机、重复两次、没有：全部拒绝。`Origin` 缺失、`null`、别的端口：403。`X-HTTP-Method-Override` 不起作用。静态文件目录走不出去。
- 127.0.0.1 别的端口上的网页：它确实收到了会话 Cookie（文档写明的残余）；`fetch` 读取、`no-cors`、带页面令牌头、`text/plain` 的 POST、引用脚本、嵌入框、`window.open` 之后读取，全部失败；终端里没有多出一次申请。
- 码：8 位、两分钟、错三次作废、一次一个、只绑一份内容；策略写入的内容在要码时已经定下来，之后改不了。
- `console.key` 的访问列表只有当前用户与 SYSTEM。

**锁的先后（问题 1）**：400 轮多线程，三个 hook 在取、页面在批准、同时来一次浏览器类调用：锁之前交出 479 次批准，PreToolUse 得到回答之后 0 次，写策略的检查也没有一次通过。

**批准绑的是不是那一个调用（问题 3）**：目录、提示编号、会话、子 agent、输入里多一个空格，只要有一处不同就不对上；第二处安装的 hook 得到"不用等"；批准只交给登记的那个编号，只交一次；旧版本号、别的控制台编号、重复回答都被拒。常驻进程重启后控制台不再被认识，网页进程就此作废，不会自己重新打开。

**失败的方向（问题 4）**，真 hook 进程：

| 情形 | 结果 |
|---|---|
| 常驻进程不在；`approval` 收到坏的 JSON | 不输出，退出码 0 |
| `approval` 收到 PreToolUse；`pre` 收到 PermissionRequest | ask |
| settings 里少了这个 hook，而安装记录里有 | ConfigChange 拦下，退出码 2 |
| settings 里有，而安装记录里没有 | 按来路不明的 hook 拦下，退出码 2 |
| 不带 `--web-approval` 再 `init`；`uninstall` | hook 去掉；settings 逐字节恢复原样 |

**显示（问题 5）**：

- 5000 个空格、3000 个制表符、2000 个换行之后的内容都还在框里，看得见。
- 在 Edge 里逐个画了 U+0021 到 U+2FFFF 中没被标出来的字符，没有墨迹的只有 U+FFFC；它在真的页面上显示成一个小方块，和不带它的卡片不同。也就是说 F1 的修复在这台机器的字体上是完整的。

**策略写入（问题 6）**：提议不能用内置规则的名字，不能带 `web_console`、`mode` 等键；只新增，`verify_merge` 用真的加载器核对；替换文件的前一刻再问一次常驻进程；文件在中间变过就拒绝。agent 改网页的静态文件和控制台代码是 deny，改虚拟环境里的 `starlette`、`uvicorn`、`anyio` 是 ask。

**没装、没开时（问题 7）**：旧代码（`7feb21c`）与现在的代码对照，默认策略的 698 条不同输入（含浏览器类工具、127.0.0.1 的网络访问）判决、规则、理由 0 处不同；`build_hook_groups` 的输出相同；查看器 22 个请求的状态码与安全头相同，写接口的路径仍是 405 或 404。唯一的差别是 `pre`、`config` 收到 `PermissionRequest` 时错误说明的措辞，结果不变。另外有三处与开关无关的新东西：每次启动写 `console.key`；`policy.yaml.lock`；`boundkeep policy` 记不进日志就不写。都写在文档里了。

## 6. 试过、没有成立的

- 用 `1e999`、坏的 UTF-8 让客户端解析失败：同样不锁，但 Claude Code 写出来的 JSON 里不会有，没有算作可行的路。
- `CONSOL~1.KEY`、`\\?\`、`::$DATA`、尾随的点、`cat ~/.boundkeep/cons*`、`git diff --no-index`、`ln`：都是 deny（短名那条在默认策略里靠 `no-secret-read`）。
- 端口写成 `%35%30123`、`$((50000+123))`：避开了按文字查的规则，结果是问，文档写明。
- 连续 3000 次取随机端口没有一次重复，没有得到"重启后还是同一个来源"。

## 7. 没有覆盖到的

- **真实的 Claude Code**：没有启动。确认框与页面谁先答、等满 590 秒、plan 与 `auto` 模式下 `PermissionRequest` 的 allow 算不算数，都要靠手工验收。MC-1 的嵌套参数会不会被宿主原样送出，也在这一项里。
- 真的 Windows-MCP、Claude in Chrome：只核对了名字，没有装、没有运行。
- POSIX、Firefox、Chrome、Safari、PowerShell 7；有界面的浏览器里后台标签页的行为。
- 别的 Windows 用户连这个端口或管道（这台机器上没有第二个账户可用）。
- 真实的 LLM 后端；"一句话"入口只读了代码。
- 归一化层只从"能不能读到 `console.key`、能不能碰到控制台"的角度抽查，没有重审。

## 8. 与 `docs/reports/M6.md` 第 4 节自查的对照

| 本报告 | 自查里有没有 |
|---|---|
| MC-1 | 没有。第 7 节只写了"hook 没连上常驻进程（管道太忙）"，并说 `PermissionRequest` 会再锁一次；解析失败时两个 hook 都不会 |
| MC-2 | V6 补过一批词（`Click-Tool` 等），同一个服务的其他工具没有补到 |
| MC-3 | V10 的前半；终端读写没有提 |
| MC-4 | F1 的延续：F1 修了看不见的字符，没有改终端一侧；点名按文字系统，漏了拉丁文字与标点 |
| MC-5 到 MC-10 | 没有 |

自查里说"已修"的抽查了八条，都成立：V7、V8、F1、F9 实测，V2、V4、F7、F13 只读了代码。

## 9. 建议的处理顺序

1. **MC-1 与 MC-2 一起改**，先改规格 §11"锁"：锁的条件从"认出了浏览器类工具"改成"没认出它是无害的"，解析不了的事件算最坏的一种。两条改的是同一处约定。
2. MC-3：一处条件。
3. MC-4、MC-5：各补测试。
4. MC-6 到 MC-10：随手改，或只改文字。

X1 的放行条件是高危清零，这一条现在满足。我的建议仍是**先修 MC-1、MC-2 再发布**：网页审批的安全说法（README、`docs/web.md` 5.2 的"控制台马上锁住"）在这两种情形下不成立，而使用者看不出来。修完之后要复审的是锁这一处，不必重审整个 M6。

## 10. 审查时的基线

审查时（2026-12-12 下午）的代码，`HEAD` 是 `7feb21c`，改动没有提交。Git Bash 里 `git diff HEAD -- src policies | git hash-object --stdin` 是 `1d9ff986e00026172e1f05e088b2f4b13fc12dea`；`src` 下未跟踪文件的哈希列表再取一次哈希是 `ee5a03519dc0488de074b7a872974c1af7b465bf`。

- `tests/unit/test_m6_*.py` 与 `tests/e2e/test_m6_approval_flow.py`：631 passed，0 failed，6 分 43 秒。MC-1、MC-2、MC-4、MC-5 没有测试碰到；MC-3 的现状被 `test_code_is_not_sent_to_the_model_while_the_console_is_unlocked` 钉住了（注释写 "open, but locked: as before"），要改的话这条测试也要改。
- `scripts/smoke_web_console.py`：17 项，0 失败。
- 没有跑全量测试。

复现脚本（`p1` 到 `p13`）不在仓库里，放在本组会话共享笔记目录的 `M6-x1-probes/`。MC-1 的完整链路是 `p4_real_lock.py`，MC-2 是 `p9_lab2.py`，MC-3 是 `p10_before_unlock.py`，MC-4 是 `p7_web.py`、`p5_misc.py`、`p12_show.py`，MC-5 是 `p4_real_lock.py` 的后半和 `p6_keyscan.py`。它们只用临时目录，跑之前要把脚本里的仓库路径改成自己的。
