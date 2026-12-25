# M8 手工验收与第三次复查之后的小修（规格修订 81）

日期：2026-12-23。两处来源：

- 手工验收（使用者 2026-12-23 做，`docs/manual-acceptance-m8.md`）：功能全部符合，一条显示上的发现。
- 第三次复查（做前两轮审查的同一个独立会话，`docs/reviews/M8-review-3.md`）：没有高危、中危；低危 S-1，信息 S-2 到 S-5。

使用者说"可以，按第 2 种改"。先改规格（§5、§7、§10、§11、§12、§14、§16）和威胁模型 §4a，再改代码。

没有调用任何 LLM，没有启动真实的 Claude Code，没有读密钥、`.env` 和留出集，没有下载任何东西，没有对真实的 `~/.boundkeep` 写任何东西，没有动 `E:\bk-lab-m8`。费用 0。**这一轮还没有复查；标记在 VS Code 扩展与桌面应用里的样子还没有人看过**（验收单末尾留了两步）。（2026-12-24 补：之后做了第四次复查，`docs/reviews/M8-review-4.md`；使用者也复看了标记，两处都符合，没有截图，见验收单末尾。）代码只在本地分支 `m8-content-scan`，没有推送。

## 1. 逐条处理

测试除注明的以外都在 `tests/unit/test_m8_x1_fixes3.py`。

| 编号 | 问题 | 现在 | 哪条测试证明 |
|---|---|---|---|
| 验收的发现 | VS Code 扩展 2.1.357 与桌面应用 2.1.355 把 hook 的理由放在约 9 行高、要滚动的框里；理由约 870 个字符时，排在最后的提醒不滚动看不到 | 带提醒的理由开头加一个写死的标记，见第 2 节 | 第 2 节 |
| S-1 低 | 命令一刻不停时：轮到的那一份记 `timeout`，排着的、没试过的一起记 `load-timeout`，刚打开扫描时状态变成 `unavailable:worker-exited`，`doctor` 说扫描器反复失败 | 期限照旧按钟表走；到期时这一步多半是被判断停住的，就记新的原因 `paused`，不算失败，排着的不丢。见第 3 节 | 第 3 节 |
| S-2 信息 | 暂停或恢复的调用自己慢时，发起它的那一次判断跟着等；规格写的是"判断不等它" | 只改文字：规格 §11"停不了"、威胁模型。超过 2 秒是问，不会放行 | — |
| S-3 信息 | 轻的命令不停地来，扫描只剩一半到四分之一的速度 | 只改文字：规格 §11"期限照走"写进复查量到的数（1 路 `git status` 剩 55%，4 路剩 26%） | — |
| S-4 信息 | 三份的路径都缩短之后可能写成一样的 | 只改文字：规格 §7"那一段话"、威胁模型 | — |
| S-5 信息 | 规格里三句话和代码不一样 | 三句都照代码改了：§10 第一行（子进程一直被停着时报不了超时，见新的一行）；§11"停不了"（见 S-2）与"期限照走"（见 S-1）；§7 缩短的顺序（三份、两份，再换短一档的路径重新从三份试起） | — |
| 新的限制 | 在 VS Code 里改已发出的消息会换 `session_id`，提醒不跟过去 | 只写文字：规格 §7"提醒"、两份 README、威胁模型、`docs/hook-behavior.md`。见第 5 节 | — |
| 验收单 | 结果没有填；两处不准 | 填了每一行的结果和"发现"；加载模型改到 A1，桌面应用的模式写成"新会话自带的那个"；末尾加"修订 81 之后的复看"，B7、C7 各一步，结果留空 | — |
| 两种权限模式 | 文档里写着 `bypassPermissions` 没测 | 改成这次的结论，范围写准：只在桌面应用 2.1.355（Windows）上量了 `auto` 与 `bypassPermissions`，两种都弹框，后一种拒绝后命令不执行；终端与 VS Code 的这两种模式没有测。改了规格 §5、§16 第 28 条，两份 README，威胁模型 §4a，`docs/platforms.md`，`docs/hook-behavior.md`，`docs/m8-plan.md` | — |

## 2. 理由开头的标记

**原文**：`[ipiscan note at the end]`，25 个字符。发出去的理由是

```
boundkeep: [ipiscan note at the end] <规则与灰色的理由，原样>. ipiscan: this session read `…` …. It can be wrong.
```

- 在哪里加：`scan/hint.py` 的 `added()`，由 `daemon/server.py` 的 `shown_reason()` 调用。只有这一处知道标记；判定管线、规则、发给 LLM 的请求、hook 客户端和页面的文件里都没有这几个字（`test_only_the_last_step_knows_the_mark`）。
- 位置：理由以 `boundkeep: ` 开头时写在它后面，否则写在最前面。常驻进程给的 ask 理由都以 `boundkeep: ` 开头。
- 先查过有没有代码按 `boundkeep: ` 开头来认理由：只有审批页去掉这个前缀再显示，它用的是不带标记的那一份。
- 只在这一次真的加了提醒时才有：没有提醒的 ask、deny、`audit-only`、hook 客户端自己回答的 ask 都没有。
- 不占规则与灰色理由的 600 个字符，也不占提醒的 300 个：600 个字符的理由一个字不少（`test_the_mark_takes_no_room_from_the_reason_or_the_sentence`）。
- 审计日志的 `reason` 是发出去的全文。
- 网页审批页不变：规则的理由一行，提醒单独一行，都没有标记（`test_the_approval_page_shows_the_reason_and_the_sentence_and_no_mark`，浏览器测试 `test_m6_browser.py` 加了一句）。日志查看器的详情显示的是审计记录，所以那里看得到标记。
- 判决、`decided_by`、发给 LLM 的请求都不变（`test_the_llm_is_asked_the_same_with_and_without_a_find`，第 6 节的判决比较）。

| 测试 | 看什么 |
|---|---|
| `test_the_mark_is_short_and_fixed` | 原文、长度、只有 ASCII |
| `test_where_the_mark_goes`（8 种） | 位置、句号、空理由；没有提醒时理由原样 |
| `test_a_question_with_the_sentence_begins_with_the_mark` | 真的常驻进程对象：整句逐字相同；只说一次；日志记的就是发出去的 |
| `test_another_session_gets_neither`、`test_only_a_question_gets_it`、`test_audit_only_has_no_mark` | 别的会话、deny、不决定、`audit-only` 都没有 |
| `test_a_question_nobody_reviewed_in_time_has_it_too` | 常驻进程超时回答的问也带（它带提醒） |

## 3. S-1：命令一刻不停时

**选的做法**（协调会话的倾向，审查建议的第 2、3 条）：期限照旧按钟表算；到期时看这一步里扫描停着的时间，不少于一半就算"被停住"。

- **多久算被停住**：`scan/pause.py` 记下子进程一共停了多久（`held_s()`，不拿锁）。每一步开始时记一个数，到期时相减，和这一步用掉的时间比，不少于一半就是。两个数用扫描器的同一个钟。
- **哪几步**：加载（60 秒）；每份（子进程恢复之后自己报超时的 180 秒，和父进程再加 30 秒的 210 秒）；启动时便宜的检查（60 秒）。
- **被停住时**：
  - 轮到的那一份记 `not-scanned`（`paused`），不记 `timeout`、`load-timeout`。
  - 不算失败：不计入连续失败，不退避，不熔断，`ping` 不写 `unavailable`。
  - 排着的留在队列里。
  - 子进程自己报超时的，留着；加载和"再加 30 秒"到期的，结束它（它之后的回答没有人听了），下一份启动新的。
  - 检查没做成：状态留在 `checking`，过 60 秒再查一次；这期间来的文档照常去加载，加载成了就不再查。
- **记录**：`scan` 记录多一项 `paused_ms`，这一份在扫描的线程手里时扫描一共停了多少毫秒；不到 1 毫秒就没有这一项。扫成的也记，这样 `scan_ms` 很大时看得出是不是被停的。
- **`doctor`**：`paused` 列在没扫成的原因里（它们确实没扫），旁边说明这个词的意思，写明扫描器没有坏。不说"反复失败"。
  - （2026-12-24 更正，第四次复查 T-1、T-5："扫描器没有坏"说得太死，扫描器真的卡死、判断又占一半以上时间时也记 `paused`；而且这句说明放在 `fix` 里，只在那一行是警告时才打印。修订 82 改了这两处，见 `docs/reports/M8-x1-fixes-4.md`。）
- **仍然有界**：每一步到期限就结束；命令一直不停时，每过一个期限有一份记 `paused`，至多每 60 秒启动一个子进程（检查是每 120 秒一个）；排队的上限还是 32 份。
- **没有变的**：一次判断最多让扫描停 2 秒；判决不受影响；每份文档一条记录；没扫成的从不写成 `nothing-found`；停着的时间不到一半的，照旧是 `timeout`、`load-timeout`、`worker-exited`，照旧算失败。

**没有照字面做的一处**：协调会话写"没试过的文档不记成 `load-timeout`"。被停住的时候做到了。**真的加载超时**（不是被停住，比如模型文件所在的盘坏了）照旧：排着的一起记 `load-timeout`，规格 §10 那一行没有改。理由：那一行是修订 78 定的，这一轮没有让改；要改的话，连着 5 次失败之后熔断，没试过的照样会记成熔断的那个原因，得一起想。

| 测试 | 看什么 |
|---|---|
| `test_calls_that_never_stop_fail_no_scanner_and_drop_no_document` | 模型已加载：轮到的记 `paused`，另外 3 份没有记录；命令停了都扫成；失败数 0，状态 `running` |
| `test_a_model_that_cannot_be_loaded_while_calls_are_judged` | 模型没加载：同上，没有一条 `load-timeout` |
| `test_calls_that_go_on_cost_a_document_and_a_child_per_limit` | 命令持续三个期限：3 份 `paused`，启动 4 个子进程，其余 2 份扫成 |
| `test_a_queue_that_fills_up_while_calls_are_judged` | 排队上限还是 32 |
| `test_a_timeout_the_child_reports_after_it_stood_still` | 子进程自己报的超时：停着时是 `paused`，没停时是 `timeout`；子进程一直是同一个 |
| `test_a_step_that_stood_still_for_less_than_half_is_a_real_timeout`、`test_loading_that_is_slow_by_itself_is_what_it_was`、`test_a_check_that_fails_by_itself_is_what_it_was` | 不到一半的照旧 |
| `test_a_check_that_is_held_up_says_nothing_bad_and_is_tried_again`、`test_a_document_that_loads_answers_what_the_check_asked`、`test_another_model_is_checked_at_once` | 检查被停住时状态一直是 `checking`，隔 60 秒再查；加载成了就不查；换了模型马上查 |
| `test_a_document_that_is_scanned_all_the_same_says_how_long_it_stood_still`、`test_the_time_it_stood_still_is_on_the_scanner_s_own_clock`、`test_a_child_somebody_ended_is_not_called_paused` | `paused_ms` 是这一份的；同一个钟；被关掉、被停止的照旧记那个原因 |
| `test_the_time_it_stood_still_adds_up` 等 6 条 | `held_s()`：停着才算，停不成不算，恢复不了的一直算到它被结束，不拿锁 |
| `test_the_record_the_log_and_doctor`、`test_doctor_when_most_were_held_up`、`test_doctor_explains_the_word_only_when_it_is_there` | 记录、`boundkeep log`、统计、`doctor` 的话 |

### 用真的 `int8` 模型跑的

`scripts/compare_busy_scan.py --variant int8 --files 20000 --streams 6 --queued 8`（这一轮加的 `--queued`、`--flood`、`--loaded`）。真的 `boundkeep serve`、真的 ipiscan 和模型；项目在 E 盘，2 万个文件；6 路 `grep -r x .` 不停地来，每秒 11 条；排着 8 份小文档。i7-13700H，没有别的重活。时间从文档排上队算起。

| | 命令持续 | 每秒问到的状态 | 轮到的那一份 | 另外 7 份 |
|---|---|---|---|---|
| 模型还没加载 | 70 秒 | `loading` 70 次 | 第 60.0 秒记 `paused`，`paused_ms` 59954 | 第 73.3 到 73.7 秒都扫成（命令停下后 4 秒内）；其中第一份 `paused_ms` 10406 |
| 模型已经加载（`--loaded --flood 215`） | 215 秒 | `running` 210 次，`loading` 5 次 | 第 210.0 秒记 `paused`，`paused_ms` 210000 | 第 218.1 到 218.5 秒都扫成；其中第一份 `paused_ms` 5688 |

两次都没有 `load-timeout`、`timeout`，状态没有变成不可用，最后是 `running`。

## 4. 做法里自己定的几处

协调会话说"做法你定"的地方，定成了这样：

- **标记的原文** `[ipiscan note at the end]`：用了协调会话举的那个例子，它和给使用者看过的说法（"说明末尾有 `ipiscan` 的提醒"）是同一句话。
- **新原因的名字** `paused`。
- **多半**：这一步里停着的时间不少于用掉的时间的一半。
- **到期时子进程的去留**：它自己报的超时，留着（模型不用重新加载）；它一直停着没有回答的，结束。留着一个欠着回答的子进程，要改它和父进程一问一答的约定（没读走的回答至多一行），这一轮不动。
- **检查被停住**：留在 `checking`，60 秒后再查；没有另加一种状态。
- **`paused_ms` 记在每一条停过的记录上**，不只是没扫成的。
- **`doctor`**：没有另加一项检查，只在原来数最近 7 天的那一项旁边解释 `paused`。没扫成的占多数时那一项照旧是警告，因为它们确实没扫。
- **时钟**：停了多久和这一步用了多久，用扫描器的同一个钟算。Windows 上 Python 3.11、3.12 的这个钟一格约 16 毫秒，所以一次判断那样短的停顿多半记不到；比的是"一半"，不受影响。

## 5. 新的限制：改消息会换会话编号

- 依据是验收的记录：VS Code 扩展 2.1.357 里改一条已发出的消息，来了一个 `SessionStart`，`source` 是 `resume`，`session_id` 是新的，看到两次。桌面应用里一次普通的 resume 没有换编号，`source` 同样是 `resume`。
- 提醒按 `session_id` 记，所以旧编号下读过、还没说的不会说，说过的会再说一次。代码没有改。
- **hook 的输入里有没有上一个会话的编号**：我没有看到。仓库里 5 份 `SessionStart` 的夹具（`startup`、`resume`、`compact`、`clear`，2.1.29x）的键只有 `cwd`、`hook_event_name`、`session_id`、`source`、`transcript_path`，以及 `model`、`prompt_id`、`scratchpad_dir` 和几项用量；审计日志只记 `session_id`、`source`、`cwd`。改消息那一种的原始事件这次没有留下，新版本里有没有多出字段不知道。要知道得在 VS Code 里挂一个只记录事件的 hook 再改一次消息。

## 6. 验证

| 检查 | 结果 |
|---|---|
| 新测试 | `test_m8_x1_fixes3.py` 48 条。另改了 3 条旧测试的期望（`test_m8_daemon.py` 2 条：理由的开头；`test_m8_x1_fixes2.py` 1 条：`timeout` 改成 `paused`），`test_m6_browser.py` 加了一句断言，测试用的替身子进程多认一个词 |
| 放到修改前的代码上（`76ab13b` 的副本） | 48 条里 **38 条失败**，改过期望的 3 条旧测试也都失败。为了能导入，副本里补了三个名字（`MARK`、`OURS`、`PAUSED`）和一个照旧行为的 `added()`。38 条里：标记 15 条，行为不同；`held_s()` 8 条，测的是新函数；S-1 15 条，其中 6 条行为不同（记成 `timeout`、排着的一起记成 `load-timeout`、算了一次失败、检查不再重做），9 条用到了旧代码没有的字段或属性（`paused_ms`、`_check_at`、`_stood_still`）。通过的 10 条是对照（别的会话、`audit-only`、排队上限、真的加载超时、真的检查失败等）和 3 条只看常量的 |
| 故意改坏代码，看测试抓不抓得到 | **65 处全部抓到**，同时跑的 4 份没有改坏的对照都通过。每一处是哪条测试抓到的都看过，对得上。经过见下面 |
| 判决对照（扫描关和开） | `rules-only`、`rules+taint`、全部污染、三份 LLM 记录的重算（`rules+LLM`、`rules+LLM+taint`），各含受信任项目的一种，共 18 组：每组 690 次，**0 处不同**；发给 LLM 的请求与记录里的逐个对上，没有多出来的。ask 的理由按新的说法核对：开头是标记，中间是原来的理由，末尾是提醒 |
| 用这台真实电脑的 633 次调用再比一遍 | 判决都相同。第一遍有 1 次的灰色原因不同（遍历时时间预算先用完还是硬链接先被看到，前几轮也有）；第二遍和关着扫描的对照都是 0 处不同 |
| 真的 `int8` 模型，命令不停地来 | 第 3 节的表：两次都是轮到的那一份记 `paused`，其余 7 份在命令停下后 4 秒内扫成 |
| M8 的五个旧测试文件 | `test_m8_daemon.py` 55、`test_m8_parts.py` 118、`test_m8_scanner.py` 97、`test_m8_x1_fixes.py` 70、`test_m8_x1_fixes2.py` 47，都通过 |
| 全量测试 | 分 12 份、最多五份同时跑，37 分钟，正常优先级。收集到 35705 条：35569 通过、136 跳过、**0 失败**，合计相符；12 份都一次跑完，跑的前后代码的哈希相同。跳过比上一轮（173）少 37 条：这次是从 Git Bash 启动的，`test_norm_bash.py` 里和真实 bash 对照的 38 条跑了并通过（从 PowerShell 启动时那里的 `bash` 是用不了的 WSL，它们跳过）；另有 1 条因为运行时设了 `PYTHONUTF8=1` 而跳过 |
| 策略自带的测试，扫描开和关 | 默认 1168 条、strict 346 条，0 失败 |
| ruff、格式、mypy（`src`）、许可证检查 | 通过 |
| 验收单里重装的那条命令 | 在我的一次性环境里跑过：不联网，装上的 115 个 `.py` 文件与工作区逐个相同 |

**变异检查的经过**（教训在里面）：

- 第一遍的副本里少了 `policies` 文件夹，对照组也报错，整遍不算。
- 第二、三遍对照组仍然失败：几份同时跑的时候，测试里"命令不停"的那几个线程之间会有空当，子进程趁空当把活干完了；测试里用了十倍快的钟的那一条，检查的期限只剩 0.15 秒。两遍都不算。把"命令不停"改成后一个判断开始了前一个才结束（没有空当），期限放宽。
- 第四遍对照通过，65 处里 5 处没抓到，都是测试的缺口，不是等价的改动："一半"改成"四分之一"；拿以前停过的时间算在这一步上；被停住也算一次失败（原来的断言在后面的文档扫成、失败数清零之后才看）；加载时停着的时间算到文档那一步上；换了模型时加载成功顺手取消了新模型的检查。各补了测试。
- 补完之后对照又失败一次：测试里加载的期限只有 1 秒，电脑忙的时候子进程光启动就用掉一半多，"停了不少于一半"不成立。这是测试的尺度，真的期限是 60 秒；测试里改成 2 到 3 秒。
- 第五遍：4 份对照通过，65 处全部抓到。

新测试五到六份同时跑了四次，都通过。

## 7. 代价

- 带提醒的理由长了 26 个字符。理由短、本来不用滚动的时候也有这个标记。
- `paused` 的那几份没有提醒。agent 可以故意不停地发命令让文档扫不成：日志里每份一条，`doctor` 会列出来；真实的 agent 两条命令之间要想几秒，做到这么密要一轮里并行发很多要遍历的调用。
- 命令一直不停时，每 60 秒（加载）或 210 秒（每份）结束并重开一个子进程，模型要重新加载。
- 便宜的检查被停住时，状态是 `checking` 而不是结论；这期间 `doctor` 只能说"正在找 ipiscan 和模型"。

## 8. 没有把握的、没有做的

- **标记在那个框里的样子没有人看过**。它排在最前面，按那个框的样子应当不滚动就看得到，这是推断。验收单末尾留了两步。（2026-12-24 补：使用者复看了，VS Code 扩展 2.1.357 与桌面应用 2.1.355 里不滚动都看得到开头的标记，滚到底看得到提醒；没有截图。）
- **真的加载超时仍然连带排着的**（第 3 节）。要不要改，请协调会话定。
- **"多半"定在一半**。别的定法都说得通（比如"只要停过就算"会把真的慢文档也说成被停住）。一半的含义是：这一步里它跑的时间比停的时间少。
- **扫成的记录也带 `paused_ms`**：要求里只说没扫成的要记。多记是为了让 `scan_ms` 看得懂；嫌多可以去掉，一行代码。
- POSIX 上没有跑：`held_s()` 不分平台，但那里的暂停本身没有实测（规格 §16 第 34 条）。
- 没有重做的：内容不外泄的检查、失败注入（真模型）、MS-1 的时间。这一轮没有碰那些代码路径以外的东西，但也没有重量。
- `fp32` 没有跑 S-1 的情形。
- 读代码看到、没有复现、没有改的一处（修订 78 就有）：扫描关掉之后在线程醒来之前又打开同一个模型时，旧的子进程对象没有被收尾就被检查的子进程顶掉；进程本身已经结束，漏的是它的 Job 句柄和暂停用的句柄。（2026-12-24：第四次复查复现了，T-3；仍然没有改，记在 `docs/reports/M8.md` 第 10 节。）
