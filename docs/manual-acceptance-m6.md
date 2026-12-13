# M6 手工验收：网页审批与策略编辑器

> 状态：步骤已写好，等使用者在自己的终端里做。结果记在每一步的"结果"里。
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
| A1 | 页面上点"Unlock…"，把 8 位数字打进窗口 2 | 页面变成"Unlocked"，窗口 2 打印 Unlocked | |
| A2 | 让 Claude 运行 `python -c "print(1)"`，等确认框出现 | 页面上同时出现这一条，命令全文一样；头一秒按钮点不动 | |
| A3 | 在页面上点"Approve once" | 确认框自己消失，命令执行，页面写"Approved. It ran." | |
| A4 | 再让它运行 `python -c "print(2)"`，在页面上点"Refuse" | 确认框消失，命令没有执行，Claude 说被拒绝 | |
| A5 | 再来一条，在**确认框**里回答 | 页面上那一条变成"Over: answered in Claude Code…" | |
| A6 | 再来一条，两边都不动，等 10 分钟 | 页面上那一条变成"nobody answered here in time"，确认框还在；之后在确认框里批准，命令照常执行。**这一步是第一次在真实宿主里等满 590 秒** | |
| A7 | 让它运行一条带假密钥的命令，比如 `echo API_KEY=not-a-real-key-123456` | 只有确认框；页面下方"Asked in Claude Code only"写明原因 | |
| A8 | 换一个 MCP 工具试试（没有配 MCP 服务就跳过，记一笔）：让它用一个名字里没有 browser、click 之类的工具，比如某个 `mcp__github__…` | 控制台先锁上：页面和窗口 2 都写明是哪个工具；再点"Unlock…"时窗口 2 先列出它，输新的码之后照常能用 | |
| B1 | 关掉 Claude Code。把 `web_console:` 换行 `  lock_tools: [WebSearch]` 加到 `E:\bk-lab-m6\home\policy.yaml` 末尾，重新打开，让它随便搜一下网页 | 页面马上变成"This console is over"，窗口 2 打印 LOCKED；"Unlock…"点不动 | |
| B2 | 窗口 2 里 Ctrl+C，重新启动控制台 | 换了端口；启动时列出那次 WebSearch（还没执行完的话另列一次），请你换一个没有 agent 操作过的浏览器，要你打 `yes`；`--open` 这次不打开浏览器，自己点链接 | |
| C1 | 解锁，"Policy"页里粘贴下面的提议，点"Check it" | 列出要加的规则和回放结果 | |
| C2 | 点"Write it…"，先看窗口 2 里列出的内容，再输码 | 窗口 2 里有这条规则的全文（`id: no-curl`、`action: deny`）；输码之后页面写"Written." | |
| C3 | 点"Take the last write back…"，再点"Write it…"，输码 | 策略文件和 C2 之前逐字节相同 | |
| D1 | 用 VS Code 打开 `E:\bk-lab-m6\proj`，在扩展里重做 A2 到 A5 | 和终端里一样 | |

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

## 收尾

关掉 Claude Code 与 VS Code，窗口 1、2 里 Ctrl+C，然后：

```powershell
uv run boundkeep --home E:\bk-lab-m6\home uninstall --project-dir E:\bk-lab-m6\proj
```

`E:\bk-lab-m6` 用完可以删掉。
