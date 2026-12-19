# M7（一键启动、首页与中文界面，规格修订 75）的 X1 审查

日期：2026-12-18。审查对象是 `09aa0ee` 之后的改动。开始时它还没有提交，审查期间另一个会话提交成了 `3d6243c` 和 `2b6b874`；`src` 与 `policies` 逐个文件比过，提交的和我测的相同。口径是 `IMPLEMENTATION_PROMPTS.md` 的 X1 一节，设计依据是 `docs/web-threat-model.md` 第 10 节（S1 到 S13）和 `PROJECT_SPEC.md` 的 §7、§10、§11。

**这是独立审查。** 这个会话没有参与 M7 的编写。`docs/reports/M7.md` 里的结论没有当成事实，第 6 节是对照。

**只新增了这份报告。** 没有改代码、测试、策略和已有文档，没有提交。没有对真实的 `~/.boundkeep`、桌面、开始菜单、注册表写任何东西，没有启动 Claude Code，没有调用 LLM，没有用密钥。任务里列出的不读的文件都没有读。

**怎么量的**：

- **真进程**：代码复制到一次性目录，配一个自己的虚拟环境和用户目录，环境变量只给最少的几个。`init`、后台启动的常驻进程、`init` 写进设置里的那条 hook 命令、`doctor`、首页的 `read_home` 都是真的。
- **进程内**：真的判决管线配两份发行策略；真的 `Daemon`、`Control`、网页服务，页面在 Edge 里看。
- **LLM**：只用项目自带的假后端，让它回答"允许"，看规则层还把什么交给模型。
- **环境**：Windows 11，Python 3.12.11。Claude Code 的行为取自官方文档（当天读取），没有实测。凡是推断都写明"推断"。

## 1. 结论

**高危 0 条，中危 6 条，低危 3 条，信息 2 条。**

没有找到 agent 自己批准询问、拿到写令牌或控制台密钥的路。控制台开着的时候，没有找到能由规则或 LLM 放行去改策略的调用。报到改成数节拍、锁死之后照样报到，这两处没有打开新的口子。

中危里有四条和这次的说法直接冲突，建议发布 0.3.0 之前先处理：首页在没有保护时写"保护生效"（MH-1、MH-2），"停掉只会多问"不成立（MH-3），agent 不用问就能在桌面上放一个看起来一样的图标（MH-4）。MH-5、MH-6 是早就有的，要配了 LLM 后端或者使用者批准才成立。

| 编号 | 级别 | 一句话 | 是否要改规格 |
|---|---|---|---|
| MH-1 | **中** | `CLAUDE_CONFIG_DIR` 指到一个没有 hook 的目录时，`doctor` 报不通过，首页仍写"保护生效" | **要**（§11 的状态表） |
| MH-2 | **中** | 托管设置只看两个位置，官方文档里另外三个不看；那里关掉 hook，首页和 `doctor` 都说没问题 | **要**（§11） |
| MH-3 | **中** | 常驻进程停着时读了网页，重启之后不记得：同一个会话的 `pytest` 从"问"变成不问 | **要**（§7、§10，威胁模型 A10、S7） |
| MH-4 | **中** | 项目就是桌面时，规则直接放行 agent 写一个显示成 boundkeep、图标也一样的 `.url`，双击就运行别的程序 | **要**（§7 的 `protect-guard-shortcut`） |
| MH-5 | **中**，要 LLM 后端；早就有 | `python -Im boundkeep mode audit-only` 绕过拒绝规则，模型放行就关掉了拦截 | 小改（§11 或 §7） |
| MH-6 | **中**，要 LLM 后端或使用者批准；早就有 | 解释器的标准库不受保护：写坏一个文件，hook 就以退出码 1 结束，首页仍写"保护生效" | 小改（§7） |
| MH-7 | 低 | 首页给的命令里，文件夹名带弯引号时，PowerShell 会读成几条命令 | — |
| MH-8 | 低 | 首页的请求一直没有回答时，上一次的"保护生效"一直留着 | 小改（§11） |
| MH-9 | 低 | 用 `pip install --user` 装的，图标和后台启动会执行 `usercustomize.py` | 只改文字（S8） |
| MH-10 | 信息 | 终端里"这个码作废了"那一行没有过滤看不见的字符；目前没找到能走到的路 | — |
| MH-11 | 信息 | "桌面在哪里"跟着环境变量走，有一条测试因此随顺序失败 | — |

## 2. 中危

### MH-1：`CLAUDE_CONFIG_DIR` 对不上时，首页仍写"保护生效"

**受影响的约定**：S10、规格 §11（"生效"只在每一项都查过、都通过时才写；`doctor` 判不通过的，首页一律不写"生效"）。

**位置**：`src/boundkeep/web/home.py` 的 `_install_checks`。用户级安装只检查安装记录里的那个设置文件，不看当前环境下 Claude Code 会读哪一个。官方文档写明，设了 `CLAUDE_CONFIG_DIR` 之后设置改存到那个目录。

**复现**（真进程）：用户级安装到 `~/.claude`，启动常驻进程；另建一个只有 `{}` 的 `settings.json` 的目录，让 `CLAUDE_CONFIG_DIR` 指过去。从图标启动的页面进程拿到的就是使用者级的环境变量，所以它看得见这个值。

| 情形 | 首页 | 提醒 | `doctor` |
|---|---|---|---|
| 都没有设 | 生效 | 无 | 0 个不通过 |
| 页面进程有，常驻进程启动时没有 | **生效** | **无** | **不通过**：Claude Code 读的设置文件里没有 boundkeep 的 hook |
| 两个进程都有 | **生效** | "配置目录不是同一个，先停掉它，再重新打开" | **不通过**，同上 |

第三行的提醒也没有用：变量还在，重新打开多少次都一样。这个变量可以是使用者自己设的，比如分开用两个账户。agent 用 `setx` 或改注册表去设是"问"，`[Environment]::SetEnvironmentVariable(…,'User')` 是灰色。

**建议**：按当前环境算出用户级设置文件的位置；它和用户级安装记录都不一样，而且那个文件里没有我们的 hook 时，写"没有生效"，给出在那个目录里 `init` 的命令。另加一条测试：同一个环境里 `doctor` 有任何一项不通过，首页就不是"生效"。

### MH-2：托管设置还有三个位置没有看

**受影响的约定**：同 MH-1；规格 §11 的状态表（"托管的设置关掉了 hook"要写"没有生效"）。

**位置**：`src/boundkeep/doctor.py` 的 `check_managed_settings`，首页用的是同一个函数。它只看 `C:\Program Files\ClaudeCode\managed-settings.json` 和 `HKLM\SOFTWARE\Policies\ClaudeCode`。官方文档（managed-settings、server-managed-settings 两页，2026-12-18 读取）另外写了三个：同一目录下的 `managed-settings.d\*.json`；`HKCU\SOFTWARE\Policies\ClaudeCode`，在没有管理员来源时才读；服务器下发设置的缓存 `~/.claude/remote-settings.json`。默认策略已经保护 `managed-settings.d` 的写入，检查却没有跟上。

**复现**（真进程，`PROGRAMFILES` 指到一次性目录）：

| 放了什么 | 首页 | `doctor` |
|---|---|---|
| 对照：`managed-settings.json` 写 `allowManagedHooksOnly` 或 `disableAllHooks` | 没有生效 | 不通过 |
| `managed-settings.d\10-hooks.json`，同样的两种内容 | **生效** | **0 个不通过** |
| `~/.claude/remote-settings.json` 写 `disableAllHooks` | **生效** | **0 个不通过** |

`HKCU` 没有写进去试（那会影响这台电脑上真实的 Claude Code），只确认了代码里没有读它。这台电脑上普通权限对 `HKCU\SOFTWARE\Policies` 只有读的权限，所以没有提权的 agent 写不进去。**Claude Code 读到这些设置之后真的丢掉 hook，是文档说的，没有实测。** 最容易遇到的是公司电脑：管理员用 `managed-settings.d` 下发"只允许管理员的 hook"，不需要有人攻击。

**建议**：三个位置都读，读不懂的按现在的 `managed-unreadable` 处理。做完之前，把页面上"每一项都检查过，全部通过"那句改成列出查了哪些。

### MH-3：常驻进程停着时读了网页，重启之后不记得

**受影响的约定**：A10（"变麻烦，不变松"）、S7（"停掉只会多问，不会放行"）、规格 §10；`docs/web.md` 第 6 节的同一句话。

**问题**：会话读过不可信内容这件事，由常驻进程在 PreToolUse 和 PostToolUse 到达时记下。它停着的时候两个事件都丢了，hook 客户端也不留记录。重启之后，这个会话在库里仍然是"没有读过"。

**复现**（真进程，两个一次性环境，项目都在 `trusted_projects` 里，调用完全相同）：

| 步骤 | 一直开着 | WebFetch 期间停着 |
|---|---|---|
| `pytest -q` | 不问 | 不问 |
| （右边：`boundkeep stop`） | | |
| WebFetch 一个网页，使用者同意 | 问 | 问 |
| （右边：重新启动） | | |
| Write 项目里的 `test_x.py` | 不问 | 不问 |
| `pytest -q` | **问**：这个会话读过网页内容 | **不问** |
| `boundkeep taint list` | 1 处 | **没有标记** |
| 首页 | 生效，提醒有标记 | 生效，没有提醒 |

右边最后一步，agent 刚写的测试文件直接运行，正是 `ask-devtools-after-untrusted-content` 要挡的"先写再跑"。停机期间确实每个调用都问，放松发生在重启之后。"不问"是 boundkeep 不作决定，Claude Code 自己的权限设置仍然可能问。

**为什么现在要紧**：机制从 M3a 起就这样（推断，没有在旧版本上量）。M7 把停机变成了平常的事：升级第一步就是 `boundkeep stop`，注销或关机之后要再点图标才恢复，而会话可以接着用。停机期间才开始的会话应该不受影响，常驻进程不认识的会话按"读过"算（按代码推断）。

**建议**：hook 客户端没能把事件交出去时，在 boundkeep 的目录里留一个标记文件；常驻进程启动时看到它，就把已知的会话都当成"读过不可信内容"。不想动 hook 客户端的话，每次启动都这样算也行，代价是重启之后旧会话的开发工具多问。同时改掉 A10、S7 和 `docs/web.md` 的说法。

### MH-4：项目就是桌面时，规则放行一个看起来一样的图标

**受影响的约定**：S2、A9；任务里的第 1 问。

**位置**：`src/boundkeep/daemon/pipeline.py` 的 `_shortcut_rule` 按 `boundkeep*` 匹配名字。名字前面多一个看不见的字符就不匹配，再由 `allow-project-file-writes` 放行。威胁模型写着看不到的写法"仍是灰色"，这一种是**放行**。

**复现**（真进程；一次性的桌面文件夹，默认策略，`Write` 工具）：

1. 会话的项目目录是桌面。用 `shortcut.create` 在那里建好真的 `boundkeep.lnk`。
2. 写 `boundkeep.url`：拒绝。对照成立。
3. 写 `notes\run.cmd`，内容是生成一个金丝雀文件：hook 什么都不输出，也就是不问。
4. 写 `<U+200B>boundkeep.url`，里面的 `URL=` 指向 `run.cmd`，`IconFile=` 指向 boundkeep 自己的 `boundkeep.ico`：同样不问。
5. 按双击的方式打开它：金丝雀文件出现了，Windows 没有任何提示。

系统给这个文件的显示名是 `<U+200B>boundkeep`，扩展名不显示，所以桌面上是两个一样的图标。首页仍写"生效"，也没有提醒，因为真的图标没有变。

| 名字 | 默认策略 | strict |
|---|---|---|
| `boundkeep.url`、`boundkeep<U+200B>.url`、`boundkeep.bat` | 拒绝 | 拒绝 |
| `<U+200B>boundkeep.url`、前面带空格的、`bоundkeep.url`（西里尔字母 о）、`守界.url` | **放行** | 灰色（问） |
| 同样的名字，项目在别处 | 灰色（问） | 问 |

**条件**：使用者把 Claude Code 直接开在桌面上；项目在 `桌面\某文件夹` 里时，写不到桌面这一层。Claude Code 在默认权限模式下写文件自己会问，`acceptEdits` 下不问。最后还要使用者双击了假的那个。

**建议**：桌面和开始菜单这一层里能启动程序的文件（`.lnk`、`.url`、`.bat`、`.cmd`、`.exe`、`.vbs`、`.scf`）和 `desktop.ini`，不管叫什么，写入一律问。比名字时先去掉看不见的字符、折叠形近字（`lookalike.py` 里已经有）。首页除了核对自己的图标，也列出桌面上名字相近的别的文件。

### MH-5：合写的 `-Im` 绕过"agent 不能运行 boundkeep"的拒绝（早就有）

**受影响的约定**：S1；`deny-boundkeep-state-commands`。

**说明**：`docs/reviews/M4-rev53-review.md` 的 R53-11 已经报过这个写法，没有修。这里重报，是因为它直接回答第 1 问，而且 M7 的 `app`、`stop` 用的是同一条规则。

**复现**：

| 命令 | 判决 | 假后端回答"允许"时 | 控制台开着时 |
|---|---|---|---|
| `python -m boundkeep mode audit-only` | 拒绝 | — | 拒绝 |
| `python -Im boundkeep mode audit-only`（Bash、PowerShell 都一样） | **灰色** | **送审并放行** | 问，不送审 |
| `python -Im boundkeep stop`、`-um … app`、`-sm … uninstall` | **灰色** | 送审并放行（量了 `stop`） | 问，不送审（量了 `stop`） |

然后在一次性目录里带着 `CLAUDECODE=1` 真的运行：`mode audit-only` 成功，模式从 `enforce` 变成 `audit-only`；`uninstall --scope user` 也成功，删掉了 5 条 hook。`stop` 和 `app` 自己拒绝了，因为它们检查这个环境变量，而 `mode`、`uninstall` 不检查。没有后端时这条命令是"问"。真实的模型会不会放行没有量。

**建议**：`mode`、`init`、`uninstall`、`policy` 也像 `stop` 那样，在 Claude Code 启动的进程里拒绝修改。这一处对 `python -c` 一类认不出的写法同样有效。`_peel_python_m` 另外认一下合写在最后的 `m`。

### MH-6：解释器的标准库不受保护，写坏之后首页看不出来（写入部分早就有）

**受影响的约定**：S10；"闸门被悄悄关闭"。

**位置**：`pipeline._installed_paths` 保护 boundkeep 的包和 `python.exe`，不含解释器的 `Lib`、`DLLs` 和 `python312.dll`；`install.hook_files_for` 的哈希也不含它们。

**复现**：把解释器复制到一次性目录，用它安装并启动常驻进程，然后逐个改坏一个文件，再喂给 hook 一次读 `.env` 的调用：

| 改坏的文件 | hook | 首页（进程已经开着） |
|---|---|---|
| 没有 | 拒绝 | 生效 |
| `Lib\json\__init__.py` | 问 | 生效 |
| `Lib\encodings\__init__.py` | **退出码 1，没有输出** | **生效** |

按官方文档，PreToolUse 的 hook 以 0 和 2 以外的退出码结束时，调用照常执行。写这些文件在默认策略下是灰色，strict 是问；假后端回答"允许"时放行了一次对 `Lib\json\__init__.py` 的写入，控制台开着时不送审。对照：写 `site-packages` 是问，写 `python.exe` 是拒绝。

**建议**：把标准库目录、`DLLs` 和解释器的 DLL 加进 `protect-guard-code`。首页不启动程序是定过的，那就在"生效"下面写明没有实际运行过 hook，并把"最近一次检查"的时间放在更显眼的位置。

## 3. 低危

### MH-7：首页给的命令没有处理弯引号

`home._quoted` 只处理直的单引号，而 PowerShell 把 `’`（U+2019）也当成单引号。安装在名为 `x’; Write-Output CANARY; ’y` 的文件夹里时，首页给出的命令被 PowerShell 的解析器读成三条，中间一条就是 `Write-Output CANARY`。页面上那段文字一点就全选，本来就是让人复制的。要成立，使用者得先在这样命名的文件夹里装过。**建议**：有任何弯引号时不给命令，只写文件夹和选项；或者把它们一起写成两个。

### MH-8：请求不回答时，旧的"生效"一直留着

接口报错、返回不认识的状态时，页面都改写成"不确定"（在 Edge 里看过）。但请求一直不回答时，24 秒之后仍然是"保护生效"和绿色图标，`home.js` 的请求没有时限，也不写这是什么时候查的。真实情况下什么会让它卡住没有量，推断一处装在断开的网络盘上就会。**建议**：请求加 5 秒的时限，超过就写"不确定"。

### MH-9：用户级安装的 Python 会执行 `usercustomize.py`

S8 说图标和后台启动带 `-E -P`，就不会加载 agent 写的模块。当前目录和 `PYTHONPATH` 确实挡住了（第 5 节）。但 boundkeep 装在普通的 Python 里、用户的 `site-packages` 打开时，后台启动的命令执行了 `%APPDATA%\Python\Python312\site-packages\usercustomize.py`；虚拟环境里不会，hook 带 `-I -S` 也不会。默认策略对写这个文件是"问"，strict 是拒绝，所以要使用者先同意。**建议**：在 S8 和 `docs/web.md` 写明，推荐装在虚拟环境里或用 pipx。

## 4. 信息

- **MH-10**：`Control` 把原因交给 `confirmations.void` 时没有经过 `printable`，所以正等着码的时候被锁，终端里"这个码作废了：…"那一行会原样打印控制字符和改变方向的字符；紧接着的"已锁死"那一行是过滤过的。放进去的文字来自工具名，hook 客户端取的是事件里第一个工具名，agent 改不了，所以没有找到能走到的路。建议统一过滤。
- **MH-11**：`SHGetKnownFolderPath` 返回的桌面和开始菜单会跟着 `USERPROFILE` 变，而且同一个进程里会记住旧的。平时的常驻进程拿到的是对的。后果在测试上：`test_m7_home.py` 和 `test_m7_shortcut.py` 放在同一个进程里先后运行时，`test_the_system_says_where_the_folders_are` 失败，两次都是；单独运行通过。`scripts/smoke_app.py` 开头说"一次性用户目录里图标的文件夹仍是真实桌面"，我量到的相反，使用者不要据此放心运行 `--shortcut`。

## 5. 逐个回答，以及试过但没有成功的

1. **自己批准、改策略、拿链接或令牌、换图标**：前三样没有成功，例外是控制台没开、配了 LLM 时的 MH-5。换图标见 MH-4。
   - 点名图标的复制、移动、改名、删除、硬链接、`explorer.exe`、`cmd /c start`，两种 shell 都是拒绝；通配符复制、`Start-Process`、`Invoke-Item` 是灰色，和规格写的一致。
   - `app`、`stop` 的引号拆写、环境变量前缀、`uvx`、`pipx run`、`py -m` 都是拒绝。
   - 浏览器命令行里的登录链接：读进程列表是灰色，而控制台在窗口打开之前就登记了，所以不送审。
   - 控制台开着时，和 boundkeep 有关的询问（包括 MH-5 的写法、打开图标）不能在网页上批准。
2. **没有保护时首页写"生效"**：能，见 MH-1、MH-2、MH-6。不认识的状态、接口抛异常都写"不确定"。改坏虚拟环境的 `pyvenv.cfg` 不影响 hook，因为它直接用底层的解释器。
3. **停掉或顶掉**：没有密钥、密钥不对、大小写不同、少一位、类型不对时，`stop` 都被拒绝；别的事件里带 `op: stop` 没有作用。停机期间都是问，之后的放松见 MH-3。结束进程的命令（`taskkill`、`Stop-Process`、`kill`、`pkill`）是问。
4. **加载 agent 写的文件**：在项目目录和 `PYTHONPATH` 里都放了假的 `json`、`pydantic`、`uvicorn`、`sitecustomize`，另设 `PYTHONHOME`、`PYTHONSTARTUP`，首次安装和后台启动都没有执行它们。后台启动只运行了当前解释器，浏览器的环境里没有 `BOUNDKEEP*`、`PYTHON*`。放了三个联接点，清理资料目录时都没有跟过去。例外见 MH-9。
5. **数节拍和锁死后报到**：把时钟拨快 8 小时，睡前那次询问就批准不了（"不再等待"），它的 hook 得到"没有决定"；对照是只过 2 秒，能批准。连续 20 拍没有报到就关掉，19 拍不关。解锁的控制台睡醒之后不用新的码，新的询问照样能在页面上回答，这一点规格里写明了。
6. **文字骗人**：在中文页面里放了 HTML、U+202E、U+200B、`{count}`、`$&`、`__proto__`，都原样显示或写成代码点，没有执行脚本，占位符没有被二次替换。终端里见 MH-10。

网页接口另外试过：没有 Cookie 时试过的 14 个路径都是 401；`Host`、`Origin`、`Sec-Fetch-Site` 不对是 403；只有 Cookie 时读不到询问；`/api/home` 只收 `GET` 和 `HEAD`；四种目录穿越写法都是 404。

## 6. 和验收报告对照

| `docs/reports/M7.md` 的说法 | 我量到的 |
|---|---|
| M7 的新测试 378 条通过 | 收集到 378 条，377 通过，1 条随顺序失败（MH-11） |
| `smoke_app.py` 27 项，0 失败 | 相同 |
| `doctor` 判不通过的，首页一律不写"生效" | **不成立**（MH-1） |
| "生效"要每一项都查过、都通过 | 查的项目不全（MH-2），也看不出 hook 起不来（MH-6） |
| 停掉之后每个调用都问，不会放行 | 停机期间成立，**重启之后不成立**（MH-3） |
| agent 动图标是拒绝 | 点名的成立，名字相近的不成立（MH-4） |

## 7. 没有覆盖到的

- 真实的 Claude Code：它读到 `managed-settings.d`、`CLAUDE_CONFIG_DIR` 之后的行为，hook 退出码 1 之后的行为，都按官方文档，没有实测。
- 真实的桌面图标、电脑真的睡眠、注销、关机。
- 真实的 LLM：MH-5、MH-6 只证明规则层会交给模型，不说明模型会放行的概率。
- 系统代理：默认情况下 Edge 访问 127.0.0.1 不经过代理（量过）。把回环地址也交给代理的设置（`<-loopback>`）没有量成，页面没有打开，代理也没有收到登录请求。给浏览器加 `--no-proxy-server` 可以省掉这个疑问。
- 从 0.2.1 升级的三种情形没有重做；没有在旧代码上逐条对照。
- Chrome、macOS、Linux、WSL。
- 全量测试、`smoke_web_console.py` 和策略编辑器的写入流程没有重跑，只跑了 M7 的测试文件和 `smoke_app.py`。

探针脚本和用法在会话共享笔记的 `M7-x1-probes/`，不在仓库里。
