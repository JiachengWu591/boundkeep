# M6 手工验收：网页审批与策略编辑器

> 状态：**2026-12-14 做完，14 步全部通过**。Windows 11；A、B 组用 CLI 2.1.335（PowerShell 与 Bash 工具），D1 用 VS Code 扩展 2.1.346。结果记在每一步的"结果"里：页面上看到的由使用者确认，等了多久、谁回答的、有没有执行由开发 agent 从实验目录的日志核对。查到的问题在"发现"一节。
> 自动测试覆盖不到的只有一件事：真实的 Claude Code、真实的确认框和这个页面一起工作。所以这里的步骤都围着它。
> 没有 Claude Code 的那一半可以先自己跑一遍：`uv run python scripts/smoke_web_console.py`（约半分钟，只用临时目录，不花钱）。

## 准备

全部放在一次性目录 `E:\bk-lab-m6` 里，用单独的 boundkeep 主目录，不碰 `~/.boundkeep` 和你的 Claude Code 设置。四个窗口，都是你自己的终端（不要在 Claude Code 里运行）。

窗口 1，安装并启动常驻进程（在仓库 `E:\boundkeep\boundkeep` 里）：

```powershell
New-Item -ItemType Directory -Force E:\bk-lab-m6\proj | Out-Null; uv run boundkeep --home E:\bk-lab-m6\home init --project-dir E:\bk-lab-m6\proj --web-approval
```

```powershell
uv run boundkeep --home E:\bk-lab-m6\home serve
```

窗口 2，控制台（同样在仓库里）。它会说明这是项目级安装，要你打 `yes`：

```powershell
uv run boundkeep --home E:\bk-lab-m6\home web --control --open
```

窗口 3，Claude Code。先看它显示的工作目录是不是 `E:\bk-lab-m6\proj`，不是就停下：

```powershell
Set-Location E:\bk-lab-m6\proj; claude
```

窗口 4 留着看日志：

```powershell
uv run boundkeep --home E:\bk-lab-m6\home log --tail 30
```

## 步骤

| 编号 | 做什么 | 应当看到 | 结果 |
|---|---|---|---|
| A1 | 页面上点"Unlock…"，把 8 位数字打进窗口 2 | 页面变成"Unlocked"，窗口 2 打印 Unlocked | 通过（2026-12-14）。页面显示 Unlocked；日志 13:32:42 UTC 有 `unlock` |
| A2 | 让 Claude 运行 `python -c "print(1)"`，等确认框出现 | 页面上同时出现这一条，命令全文一样；头一秒按钮点不动 | 通过。共问了两次：第一次（PowerShell 工具）等了 176 秒后，控制台从页面上被锁上（日志 `relock`，`by the user`），这次询问以 `locked` 结束，没有 PostToolUse；重新解锁后再问一次（Bash 工具），用来做 A3 |
| A3 | 在页面上点"Approve once" | 确认框自己消失，命令执行，页面写"Approved. It ran." | 通过。日志：等了 7.0 秒，`allow`，约 1.5 秒后有 PostToolUse |
| A4 | 再让它运行 `python -c "print(2)"`，在页面上点"Refuse" | 确认框消失，命令没有执行，Claude 说被拒绝 | 通过。日志：等了 8.5 秒，`deny`，没有 PostToolUse |
| A5 | 再来一条，在**确认框**里回答 | 页面上那一条变成"Over: answered in Claude Code…" | 通过。日志：`elsewhere`，有 PostToolUse |
| A6 | 再来一条，两边都不动，等 10 分钟 | 页面上那一条变成"nobody answered here in time"，确认框还在；之后在确认框里批准，命令照常执行。**这一步是第一次在真实宿主里等满 590 秒** | 通过。日志：等了 589.3 秒，`timeout`；约 4 分钟后在确认框里批准，有 PostToolUse |
| A7 | 让它运行一条带假密钥的命令，比如 `echo API_KEY=not-a-real-key-123456` | 只有确认框；页面下方"Asked in Claude Code only"写明原因 | 通过。日志里没有页面审批的记录，有 PostToolUse；命令里的值记成 `[REDACTED]` |
| A8 | 换一个 MCP 工具试试（没有配 MCP 服务就跳过，记一笔）：让它用一个名字里没有 browser、click 之类的工具，比如某个 `mcp__github__…` | 控制台先锁上：页面和窗口 2 都写明是哪个工具；再点"Unlock…"时窗口 2 先列出它，输新的码之后照常能用 | 通过。GitHub 的 MCP 服务没连上，改用 `mcp__claude_ai_Claude_Docs__guide`。日志：`relock`，写明这个工具；约 100 秒后用新的码解锁，接着在页面上批准 `python -c "print(5)"`，有 PostToolUse |
| B1 | 关掉 Claude Code。把 `web_console:` 换行 `  lock_tools: [WebSearch]` 加到 `E:\bk-lab-m6\home\policy.yaml` 末尾，重新打开，让它随便搜一下网页 | 页面马上变成"This console is over"，窗口 2 打印 LOCKED；"Unlock…"点不动 | 通过。日志：WebSearch 的 PreToolUse 之前 3 毫秒 `lock`，写明这个工具；在确认框里批准后搜索照常执行 |
| B2 | 窗口 2 里 Ctrl+C，重新启动控制台 | 换了端口；启动时列出那次 WebSearch（还没执行完的话另列一次），请你换一个没有 agent 操作过的浏览器，要你打 `yes`；`--open` 这次不打开浏览器，自己点链接 | 通过。端口由 56453 换成 57648；控制台启动了两次，第二次是 60905 |
| C1 | 解锁，"Policy"页里粘贴下面的提议，点"Check it" | 列出要加的规则和回放结果 | 通过。按使用者的确认；两条警告（`existing-tests-changed`、`tests-few`），和事先在策略副本上跑出来的一样 |
| C2 | 点"Write it…"，先看窗口 2 里列出的内容，再输码 | 窗口 2 里有这条规则的全文（`id: no-curl`、`action: deny`）；输码之后页面写"Written." | 通过。日志 `apply`，来源 the web console，加 1 条规则、1 条测试 |
| C3 | 点"Take the last write back…"，再点"Write it…"，输码 | 策略文件和 C2 之前逐字节相同 | 通过。撤回之后的 SHA-256 和 C2 之前相同（`18ad904e4e271355…`），日志 `undo` 也这样记 |
| D1 | 用 VS Code 打开 `E:\bk-lab-m6\proj`，在扩展里重做 A2 到 A5 | 和终端里一样 | 通过。三条都用 PowerShell 工具。日志：`print(11)` `allow`、有 PostToolUse；`print(12)` `deny`、没有 PostToolUse；`print(13)` `elsewhere`、有 PostToolUse。`print(11)` 等着的时候页面又解锁了一次，这条询问还在，3 秒后照常批准 |

C1 用的提议：

```yaml
proposal: 1
summary: no curl
impact: curl is denied
rules:
  - id: no-curl
    match: { program: [curl] }
    action: deny
    reason: no curl in this project
tests:
  - { tool: Bash, input: { command: "curl https://a.example" }, expect: deny }
```

## 发现

1. **数字出现在看不到的地方**：数字的方框在页面最上方。在"Policy"页下方点"Write it…"时页面不会滚过去，要自己滚到顶部才看得到。不影响安全，只是不好用。**已改**（同一天，使用者说"修"，规格修订 72）：修之前量了一遍，1280×720 和 1440×900 的窗口里，从策略页的按钮处看，不只是数字，所有提示（提议格式不对、正在检查、"Written."、码作废）都在窗口外。现在锁的状态、数字和提示固定在窗口最上方。改后的页面只用无界面的 Edge 测过，没有在真实的 Claude Code 旁边再走一遍。
2. A2 第一次问的时候，控制台等了 176 秒后从页面上被锁上（日志 `by the user`）。没有弄清是点错了，还是当时按钮点不动；之后的五次页面审批都正常。
3. 没有测到：Claude Code 自己的放行规则（`permissions.allow`）匹配到同一条命令时，确认框还会不会出现。使用者的设置里有放行规则，但没有一条匹配这次用的命令。

## 收尾

关掉 Claude Code 与 VS Code，窗口 1、2 里 Ctrl+C，然后：

```powershell
uv run boundkeep --home E:\bk-lab-m6\home uninstall --project-dir E:\bk-lab-m6\proj
```

`E:\bk-lab-m6` 用完可以删掉。

2026-12-14 已卸载：去掉 6 条 hook 和 `init` 建的设置文件，安装记录为空，没有留下进程；使用者真实的 Claude Code 设置和策略文件的哈希与安装前相同。
