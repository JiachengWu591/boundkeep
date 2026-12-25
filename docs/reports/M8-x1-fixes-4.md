# M8 第四次复查之后的收尾（规格修订 82）

日期：2026-12-24。来源：第四次复查（做前三次审查的同一个独立会话，`docs/reviews/M8-review-4.md`）：高危、中危 0，低危 1（T-1），信息 5（T-2 到 T-6），结论是"可以进入使用者的复看和后面的推送，没有必须先改的"。

使用者说"可以，按建议做"：只改几句话、`doctor` 的显示和测试，不碰扫描的逻辑。`scan/client.py`、`scan/pause.py`、`scan/hint.py` 一个字没有动；标记 `[ipiscan note at the end]` 和它的位置没有变。

没有调用任何 LLM，没有启动真实的 Claude Code，没有读密钥、`.env` 和留出集，没有下载任何东西，没有对真实的 `~/.boundkeep` 写任何东西，没有动 `E:\bk-lab-m8` 和 `E:\boundkeep\_m8-x1`。费用 0。**这一轮没有复查。** 代码只在本地分支 `m8-content-scan`，没有推送。验收单里"修订 81 之后的复看"两步（R-B7、R-C7）的结果仍然空着，等使用者做。（2026-12-24 补：使用者当天做了，两处都符合，结果填进了验收单；没有截图。）

## 1. 逐条处理

| 编号 | 复查说的 | 现在 | 哪里 |
|---|---|---|---|
| T-1 低 | 扫描器真的卡死、判断又占一半以上时间时也记 `paused`；`doctor` 和 `docs/web.md` 这时说"扫描器没有坏" | 只改文字，不说死。判定没有动。见第 2 节 | `doctor.py` 的 `_paused_help`，`docs/web.md` 第 45 行 |
| T-2 信息 | agent 能让和标记一样的 25 个字符出现在没有提醒的询问的理由中间 | 代码不动。威胁模型 §4a 加一句 | `docs/threat-model.md` 第 91 行 |
| T-3 信息 | 扫描关掉后同一瞬间再打开，旧的子进程对象不收尾，每次漏 2 个句柄；真实的常驻进程里碰不到 | 代码不动。记在 M8 报告"没有做、没有测的"一节（各里程碑报告都把已知问题放在那一类小节里） | `docs/reports/M8.md` 第 10 节 |
| T-4 信息 | 规格"各几十微秒"实测合起来 12 到 14 微秒；`compare_busy_scan.py` 跑完留下 `home\` 和 4 个文件；`boundkeep log` 少显示 26 个字符 | 规格那一句照量到的写。脚本改了收尾，见第 4 节。`boundkeep log` 没有动 | 规格 §11"停不了"，`scripts/compare_busy_scan.py` |
| T-5 信息 | `doctor` 只在那一行是警告时才打印对 `paused` 的解释 | 解释接在那一行的正文后面，什么级别都看得到。见第 2 节 | `doctor.py` 的 `check_content_scan` |
| T-6 信息 | "一半"改成"九成"没有测试发现；让 `held_s()` 去拿锁，对口的测试永远挂住 | 补了测试，各做了改坏代码的验证。见第 3 节 | `tests/unit/test_m8_x1_fixes3.py` |

规格和威胁模型一共改了五处：规格开头"当前进度"加修订 82 的一条；同一处 M8 那一条里"X1 审查见修订 79 到 81"的 81 改成 82；§14 M8 那一行补上第四次复查（这两处是使用者后来同意的，各一个单独的提交，见第 6 节）；§11 一句（T-4）；威胁模型 §4a 一句（T-2）。使用者 2026-12-24 复看了标记之后，规格另有三句跟着改（使用者说"可以，按建议改"，又一个单独的提交）：开头 M8 那一条加一句"标记 2026-12-24 复看过，两处都符合"，§14 M8 那一行和 §16 第 28 条里的"待使用者复看"换成复看的结果。这样规格一共改了七处，落在五行里；威胁模型一处。每一处的改前改后在共享笔记目录的 `m8-rev82-spec-changes.md`。

## 2. `doctor` 怎么说 `paused`（T-1、T-5）

**原来**（修订 81）：解释放在那一行的 `fix` 里。`doctor` 只在警告和失败的下面打印 `fix`，而"最近 7 天"那一行只有多数文档没扫时才是警告，所以平时只看得到 `not scanned: paused 1` 这个词。解释里写着 `nothing is wrong with the scanner`。

**现在**：解释是那一行正文的一部分，原因里有 `paused` 就有它，没有就没有。那一行的 `fix` 回到修订 81 之前的样子（多数没扫时是 `most were not scanned, so no hint says nothing about them`，否则是空的）。`doctor` 怎么打印各项检查没有动，所以别的检查项不可能变。

打印出来是这样（一行）：

```
[info] content-scan: in the last 7 days (as far as the audit log goes back) 2 of 3 documents were scanned; not scanned: paused 1. 'paused' most often means that tool calls were judged one after the other without a break: the scan stands still while a call is judged, and goes on when the calls stop coming. It does not show by itself whether the scanner works: if documents are still not scanned once the calls have stopped, run 'boundkeep doctor' again and see what it says about the scanner
```

- 不再说扫描器没有坏。说的是三件事：这个词多数时候是什么意思；单凭它看不出扫描器有没有毛病；命令停下来之后还扫不成，就再跑一次 `doctor`。
- 最后一句依据的是复查第 3.2 节量到的：命令一稀下来，卡死的扫描器记的就是 `load-timeout`，状态变成 `unavailable`，`doctor` 的第一行会说。
- `--json` 里解释同样在 `detail` 里，`fix` 是空的。
- `docs/web.md` 那一句照同样的意思改了。两份 README 没有说过"没有坏"，没有动。

**新旧输出的对照**（临时脚本，不在仓库里）：8 种扫描状态 × 10 种没扫成的原因组合 × 两种模式 × 有没有 `not_paused`，一共 320 种，每种把 `doctor` 关于内容扫描的输出按文字和 `--json` 各打印一遍，旧代码（`2c8f992`）和新代码各跑一次再比。640 份输出里：原因里没有 `paused` 的 320 份逐字相同；有 `paused` 的 320 份只有"最近 7 天"那一行和它下面的 `fix` 不同，别的行逐字相同。

## 3. 补的测试，和改坏代码时的结果（T-6）

**(a) "一半"这条线。** 原来的测试里，被停住的情形都是几乎一直停着，不算的那一条是三分之一，中间没有。补了两条，都在 `tests/unit/test_m8_x1_fixes3.py`：

- `test_half_of_a_step_is_where_the_line_is`（7 组）：一步 10 秒，停了 0、4、4.99 秒不算，停了 5、6.5、8.9、10 秒算。用测试自己的钟，不靠时间。
- `test_a_step_that_stood_still_for_two_fifths_or_two_thirds`（2 组）：真的子进程和真的判断。一份永远不回答的文档有 4 秒；判断占 1.5 秒时记 `timeout`、算一次失败，占 2.7 秒时记 `paused`、不算失败。

没有为了可测而动 `scan/client.py`。

**(b) `test_asking_how_long_never_waits`。** 原来是测试自己握着锁再调用 `held_s()`，`held_s()` 要是去拿锁，就永远等下去。现在由另一个线程去问，等 3 秒：拿锁的版本会在 3 秒后得到一次断言失败。

**改坏代码**（每种改法一份 `src` 和 `policies` 的副本，跑这两个测试文件里和这一轮有关的 25 条；没改坏的对照两份都是 25 条通过）：

| 改坏的是什么 | 结果 | 失败的测试 |
|---|---|---|
| "不少于一半"改成"不少于九成" | 4 条失败 | `test_half_of_a_step_is_where_the_line_is` 的 5.0、6.5、8.9 三组，`…two_fifths_or_two_thirds` 的 2.7 秒那一组 |
| 改成"不少于三分之一" | 3 条失败 | 同一条的 4.0、4.99 两组，1.5 秒那一组 |
| 改成"多于一半"（正好一半不算） | 1 条失败 | 5.0 那一组 |
| `held_s()` 去拿锁 | 1 条失败，**没有挂住**：整个运行 32.8 秒结束，和别的改法一样长 | `test_asking_how_long_never_waits` |
| 解释只在警告时才有 | 5 条失败 | `test_paused_is_explained_on_a_line_that_is_no_warning` 等 |
| 解释只在不是警告时才有 | 3 条失败 | `test_under_a_warning_it_is_on_the_line_too` 等 |
| 没有 `paused` 也解释 | 5 条失败 | `test_without_paused_the_line_is_what_it_was` 的 3 组等 |
| 不解释 | 8 条失败 | |
| 解释放回 `fix` | 6 条失败 | |
| 每个 `fix` 都打印；info 的 `fix` 也打印；警告的 `fix` 不打印 | 各 1、1、2 条失败 | `test_only_a_warning_or_a_failure_prints_its_fix` |
| 多数没扫时的 `fix` 没了 | 5 条失败 | |
| 写回"nothing is wrong with the scanner" | 6 条失败 | `test_what_is_said_about_paused_promises_nothing` 等 |
| 去掉"most often" | 8 条失败 | |
| 去掉"再跑一次 doctor"那句 | 6 条失败 | |

16 种改法都被管那个地方的测试抓到，没有碰巧失败的。

**放到修改前的代码上**（`2c8f992` 的 `src` 和 `policies`，测试用现在的）：两个文件 68 条里 8 条失败、60 条通过。失败的是 `test_m8_x1_fixes4.py` 的 6 条和 `test_m8_x1_fixes3.py` 里改过期望的 2 条，都是 `doctor` 的文字和位置。T-6 的 10 条在旧代码上通过，这是应当的：它们补的是测试的缺口，代码没有变。`test_m8_x1_fixes4.py` 另外通过的 5 条是对照（没有 `paused` 时那一行和原来一样 4 组，打印 `fix` 的规则 1 条）。

## 4. `compare_busy_scan.py` 的收尾（T-4）

- 原来：结束常驻进程之后马上用 `TemporaryDirectory(ignore_cleanup_errors=True)` 删目录，删不掉的悄悄跳过。
- 现在：结束常驻进程之后，等到它的锁文件没有人占着（它自己真的没了）再回来；目录由脚本自己删，删不掉就每 0.2 秒再试，至多 10 秒；最后还在就打印 `could not remove <目录>`。
- **复查说的"留下 `home\` 和 4 个文件"我没有复现。** 旧的收尾在这台电脑上跑了 11 遍（6 遍安静，5 遍有 6 路判断不停地来），每一遍 `stop()` 回来时锁都已经放开，目录都删干净了。我的环境里没有装 ipiscan，没有真的模型在跑，可能差在这里。所以这一处是照复查说的原因改的，不是照我看到的现象改的。
- 新的收尾量到的：8 遍（4 遍安静，4 遍有 6 路判断）目录都删干净；另用一个被别人占着的文件试：占 1.5 秒的，1.6 秒后删干净；占 14 秒的，10.1 秒后回来并打印了那句话。
- 没有用真的模型跑这个脚本：这一轮的环境里没有 ipiscan。脚本里量东西的部分一行没有动。

## 5. 验证

都在这台电脑上跑（Windows 11，Python 3.12.11，PowerShell 5.1），不联网，会联网的命令带 `HF_HUB_OFFLINE=1` 和 `HF_HUB_DISABLE_IMPLICIT_TOKEN=1`。

| 检查 | 结果 |
|---|---|
| 全量测试 | 跑的是 `846dc7f`，这一轮的五个提交都在里面；之后只提交了文档。分 12 份、最多五份同时跑，从 Git Bash 启动，61.3 分钟。收集到 35725 条：**35590 通过、135 跳过、0 失败**，合计相符；12 份的退出码都是 0，都一次跑完；跑的前后 `src`、`tests`、`policies`、`scripts`、`pyproject.toml` 的哈希相同 |
| M8 的测试文件，各自单独跑 | `test_m8_daemon.py` 55、`test_m8_parts.py` 118、`test_m8_scanner.py` 97、`test_m8_x1_fixes.py` 70、`test_m8_x1_fixes2.py` 47、`test_m8_x1_fixes3.py` 57（上一轮 48）、`test_m8_x1_fixes4.py` 11（新），都通过；`test_readme_examples.py` 15 通过 |
| `doctor` 的测试 | `test_doctor_claude_hint.py` 4 通过；`test_doctor_rules.py` 20 通过、1 跳过。提到 `doctor` 的测试文件一共 38 个，都在全量里，0 失败 |
| 判决对比，规则部分 | `scripts/compare_content_scan.py --part rules-only`、`rules+taint`、`taint-all`，每部分两组（另一组是受信任项目），6 组各 690 次判断：0 个字段不同；经常驻进程对象再判一遍，0 处不同，0 处和评测不同；没有请求发给 LLM。三次的退出码都是 0 |
| `doctor` 新旧输出对照 | 640 份：没有 `paused` 的 320 份逐字相同，有的 320 份只差那一行（第 2 节） |
| 改坏代码 | 16 种都被对口的测试抓到，两份对照通过（第 3 节） |
| 放到修改前的代码上 | 68 条里 8 条失败，都是 `doctor` 的文字和位置（第 3 节） |
| 格式与类型 | `ruff check .` 通过；`ruff format --check .` 605 个文件都已排好（上一轮 602：多了复查报告、新测试文件和这份报告，它也看 Markdown 里的代码块）；`mypy`（`src`，115 个文件）通过 |
| 别的 | `scripts/ci_shards.py --shards 4 --check` 通过（新测试文件没有记过用时，按中位数分）；许可证检查通过（15 个运行时依赖，没有变）；这一轮的改动里没有用户名、邮箱、主目录路径 |

全量测试的几点说明：

- **比上一轮多 20 条**（35705 → 35725）：`test_m8_x1_fixes3.py` 多 9 条（"一半"那条线 7 组加 2 组），`test_m8_x1_fixes4.py` 11 条。
- **跳过少 1 条**（136 → 135）。上一轮的报告写的是"另有 1 条因为运行时设了 `PYTHONUTF8=1` 而跳过"；这一轮启动时没有设这个变量。那一条是 `tests/e2e/test_hook_client_process.py::test_control_a_naive_text_mode_hook_misreads_chinese_input_under_cp936`：它要进程的默认编码是 cp936 才跑，设了 `PYTHONUTF8=1` 默认编码就成了 UTF-8。这次单独量了：不设变量时通过，设了就跳过。上一轮的逐条跳过名单没有留下，所以这是按这个机制对上的，不是逐条比出来的。
- **用时比上一轮长**（37 分钟 → 61 分钟）：第 1 份（语料那一个文件，4839 条）自己用了 61 分钟，其余 11 份在 44 分钟之内都跑完了。开头的几分钟同时在跑 `doctor` 的新旧对照；别的原因没有查。
- 第一次启动的全量在约 6 分钟时被我自己停掉，从头重跑，上面是重跑的结果。原因是发现脚本里一句注释把没有复现的原因写成了事实，先改了那句注释，并进了脚本那个提交（它的提交号因此由 `1a3f3b3` 变成 `846dc7f`；都只在本地，没有推送过）；这样全量跑的就是最终的代码。
- 全量里有 1 种警告，6 份里各出现一次：`starlette.testclient` 用 `httpx` 的弃用提示，来自几个网页的测试文件，原来就有。

**没有跑的**：

- 任何要真模型的：`scripts/compare_busy_scan.py` 本身（这一轮的环境里没有 ipiscan；它的收尾是用第 4 节那个不要模型的办法量的），真模型的失败注入，修订 80、81 那几组时间测量。
- `compare_content_scan.py` 的 LLM 回放三份和 `--part real`。判决的代码和发给 LLM 的请求这一轮没有动。
- 策略自带的测试（`boundkeep test`）没有单独跑；策略文件没有动，全量里跑它的用例都通过。
- Python 3.11、3.13，PowerShell 7，Linux 和 macOS：本机没有，要等 CI。这个分支没有推送，CI 没有跑过它。

## 6. 没有做的、拿不准的

- **T-4 的现象没有复现**（第 4 节）。新的收尾在留下文件的那种情形下管不管用，要在复查会话的环境里（真的模型）再跑一次才知道；删不掉的时候它现在会说出来，不再悄悄留下。
- **`doctor` 那句话的措辞是我定的**，比原来长了一倍，整行约 490 个字符。嫌长可以再缩；意思是协调会话给的三点。
- **`paused` 的解释放进了正文而不是改打印的规则**：这样 `doctor` 打印各项检查的那几行一个字没动，别的检查项不可能变；代价是 `--json` 里这一项的 `detail` 变长、`fix` 变空（修订 81 时相反）。没有别的程序读这两个字段。
- **规格开头 M8 那一条里的"X1 审查见修订 79 到 81"改成了"79 到 82"**（2026-12-24 补）：原来没有改，因为不在这一轮列的句子里；协调会话去问了，使用者说"可以，开始执行"。单独一个提交，在全量测试之后，只动了规格里这一个数字和这份报告里说它的两处，所以没有重跑全量。§14 M8 那一行里的"X1 审查与两次复查做完（……，修订 79 到 81）"随后也补上了（使用者说"补上"，又一个单独的提交）：两次改成三次，报告加上 `M8-review-4.md`，修订改成 79 到 82；那一行别的话没有动。之后在规格和威胁模型里搜过，没有别的"79 到 81"或"两次复查"。
- T-3 没有改代码，只记了一笔。T-2 没有改代码。`boundkeep log` 少显示的 26 个字符没有动。
- 真模型、`fp32`、POSIX、PowerShell 7：这一轮都没有跑。扫描的代码没有变。
- 标记在 VS Code 扩展和桌面应用那个框里的样子，仍然没有人看过（R-B7、R-C7）。（2026-12-24 补：使用者复看了，两处都符合：不滚动看得到开头的标记，滚到底看得到提醒。没有截图。见 `docs/manual-acceptance-m8.md` 末尾。）
