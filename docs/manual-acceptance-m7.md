# M7 手工验收：从图标开始用一遍

> 状态：**等你做**。做的时候把看到的写进"结果"一栏，或者直接告诉开发 agent，由它来记。
> 自动测试覆盖不到的只有这些：真实的桌面图标、你平时用的终端窗口、真实的 Claude Code 和页面一起工作、电脑睡眠、注销。步骤都围着它们。
> 别的可以先自己跑一遍，不用 Claude Code，不花钱：`uv run python scripts/smoke_app.py`（约一分钟，只用临时目录，不建图标）。

## 准备

用一次性目录 `E:\bk-lab-m7`，boundkeep 的文件也放在里面，不碰 `~/.boundkeep` 和你的 Claude Code 用户设置。**图标会真的出现在你的桌面和开始菜单里**，收尾时删掉。大约二十分钟，睡眠和注销两步可以另找时间做。

下面的命令都在你自己的终端里运行（不要在 Claude Code 里），先进仓库：

```powershell
Set-Location E:\boundkeep\boundkeep
```

建目录，放一个假的 `.env`：

```powershell
New-Item -ItemType Directory -Force E:\bk-lab-m7\proj | Out-Null; Set-Content E:\bk-lab-m7\proj\.env "API_KEY=not-a-real-key-123456"
```

建图标：

```powershell
uv run boundkeep --home E:\bk-lab-m7\home app --shortcut
```

## 步骤

### A 第一次打开

| 编号 | 做什么 | 应当看到 | 结果 |
|---|---|---|---|
| A1 | 看桌面和开始菜单 | 各有一个蓝色盾牌图标 boundkeep | |
| A2 | 双击桌面图标 | 出现一个终端窗口，用中文问第一个问题"要保护哪里？"。没有别的窗口一闪而过 | |
| A3 | 依次回答：`2`，`E:\bk-lab-m7\proj`，直接回车（在页面上回答：要），`2`（从现在起就问、就拦） | 列出会写的两处，都在 `E:\bk-lab-m7` 下面 | |
| A4 | 打 `yes` | 说设置好了，保护在后台启动。因为只保护一个文件夹，它会提醒"没有装给所有文件夹"，问要不要仍然打开：再打一次 `yes` | |
| A5 | 等几秒 | 出现一个没有地址栏的页面窗口，首页写着绿色的"保护生效"和 `E:\bk-lab-m7\proj`。终端窗口还在 | |

### B 和 Claude Code 一起用

另开一个终端，先看它显示的工作目录是不是 `E:\bk-lab-m7\proj`，不是就停下：

```powershell
Set-Location E:\bk-lab-m7\proj; claude
```

| 编号 | 做什么 | 应当看到 | 结果 |
|---|---|---|---|
| B1 | 让 Claude 运行 `git --version` | 首页"最近一次检查"变成刚刚，"放行"加 1 | |
| B2 | 让 Claude 读 `.env` | 被拒绝。首页"拦下"加 1，下面的列表里多一条，写着 `no-secret-read`（Claude 也可能自己就不肯读，那就跳过，记一笔） | |
| B3 | 页面上点"解锁…"，把 8 位数字打进**终端窗口** | 页面变成已解锁 | |
| B4 | 让 Claude 运行 `python -c "print(1)"`，在页面的"询问"里点"批准这一次" | "询问"旁边先出现红色的 1；点了之后，Claude Code 的确认框自己消失，命令执行 | |
| B5 | 点"日志"，看几条，再点回"询问" | 仍然是解锁的，不用重新输码 | |
| B6 | 点右上角的 English，再点回中文 | 整个页面都换了语言，没有漏掉的；仍然是解锁的 | |

### C 关掉和再打开

| 编号 | 做什么 | 应当看到 | 结果 |
|---|---|---|---|
| C1 | 页面开着的时候，再双击一次图标 | 新的终端窗口问要不要换成新的；直接回车（不打 `yes`）之后它关掉，原来的页面还能用 | |
| C2 | 关掉页面窗口 | 约 30 秒后，那个终端窗口自己关掉 | |
| C3 | 让 Claude 运行 `python -c "print(2)"` | 仍然弹出确认框，理由里有 boundkeep：保护还在 | |
| C4 | 再双击图标 | 不再问那三个问题（只问一次"仍然要打开吗"，打 `yes`），页面直接打开 | |
| C5 | 点**终端窗口**右上角的叉 | 页面窗口写着已经作废或连不上；再做一次 C3，保护还在 | |
| C6 | 双击图标打开，解锁，让电脑睡眠一分钟以上，唤醒 | 页面还能用：再解锁或直接批准一条询问都行，不用重新打开（0.2.1 在这里会作废） | |

### D 停掉

| 编号 | 做什么 | 应当看到 | 结果 |
|---|---|---|---|
| D1 | 运行下面的 `stop` 命令 | 说 boundkeep 已经停掉，之后每一步都会问 | |
| D2 | 让 Claude 运行 `git --version` | 弹出确认框，理由是连不上 boundkeep。不会直接放行 | |
| D3 | 双击图标，然后注销 Windows 再登录，重新打开 Claude Code，让它运行 `git --version` | 弹出确认框（保护没有跟着登录启动）；双击图标之后恢复正常 | |

```powershell
uv run boundkeep --home E:\bk-lab-m7\home stop
```

## 收尾

关掉 Claude Code 和页面，然后：

```powershell
uv run boundkeep --home E:\bk-lab-m7\home uninstall --project-dir E:\bk-lab-m7\proj
```

```powershell
uv run boundkeep --home E:\bk-lab-m7\home stop
```

应当看到：桌面和开始菜单里的图标都没有了，`E:\bk-lab-m7\proj\.claude\settings.json` 也没有了。`E:\bk-lab-m7` 用完可以删掉。

## 发现

（做的时候查到的问题写在这里。）
