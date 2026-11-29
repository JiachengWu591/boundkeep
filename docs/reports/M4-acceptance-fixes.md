# M4 的离线手工验收与规格修订 45

日期：2026-11-26 到 11-28。依据：`docs/reports/M4.md` 第 8 节（待使用者做的验收）、`PROJECT_SPEC.md` §8.1。使用者在自己的终端里做了离线验收，看完结论后说"现在修"。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`。提议由使用者用自己选的外部工具写，我没有替使用者写。
- `boundkeep policy` 的命令都由使用者在自己的终端里运行；我只读了终端的输出、策略文件、`policy-history` 的记录，以及临时目录里的复现（复现用的是库函数和临时的 home，没有写使用者的策略，也没有读审计日志）。
- 回放只给样本 id、标签与类别，我没有读攻击样本的内容，没有打开留出批次。
- 使用者说"分两次提交"之后才提交（`90aae3e` 代码，`2700a47` 文档），说"推送"之后才推送；没有打标签。

## 1. 结论

**离线验收：写入、历史、撤销都对；检查本身有一处安全漏洞，另有几处输出看不懂。** 在线模式（`policy add`）与真实后端的基准没有做，要使用者自己的密钥。

修订 45 处理了验收发现的问题（第 4 节）：新的拒绝 `allow-after-untrusted`、新的警告 `test-expect-looser`、四处输出与写入的改动、提示词版本 2。验证见第 5 节。

## 2. 验收怎么做的

- 使用者在 Claude 应用的 Terminal 面板里，进到仓库目录后用 `uv run boundkeep policy …` 运行。第一次在上一层目录运行，`uv` 找不到项目，报 "program not found"；进到 `E:\boundkeep\boundkeep` 之后正常。
- 每句话：`policy prompt` 生成提示词 → 使用者贴给外部 LLM，回答存成 YAML → `policy check` → `check --apply`（输入 `yes`）→ `policy history` → `policy undo` → 和事先的备份比哈希。
- 第一句（"写 migrations 目录之前问我"）是在使用者原来装的策略上做的。核对时发现那份策略是很早的默认策略：34 条规则、52 条测试，仓库里现在的默认是 90 条、702 条；它放行 agent 读项目里的密钥文件（`.claude/settings.local.json`、`.mcp.json`、`.git/credentials`、`prod.env` 等，两台假机器 33 例），而且 boundkeep 的钩子当时没有装在任何地方（`installs.json` 记录 0 条），所以它实际上不保护任何会话。对比之后使用者选择只换策略文件、不装钩子：用 `write_default_policy` 写成当前默认（与 `init --reset-policy` 写的逐字节相同），之后 `boundkeep test --policy` 1151 次 0 失败。其余三句在新默认上做。

| 句子 | 结果 |
|---|---|
| 写 migrations 目录之前问我（旧策略上） | 通过：`**/migrations/**` 加 `access: write` 的 ask；另用临时脚本补测了 17 种没在提议测试里的写法（`rm -rf migrations`、`mv migrations old`、PowerShell 的 `Remove-Item -Recurse` 等），旧策略和新默认上、两台假机器上都变成 ask。写入、历史、撤销都对，撤销后逐字节相同 |
| `npm test` 不用问我 | 被拒绝（`tests-fail`）：提议者自己写的 `tainted: true` 的那条测试期望 ask，新规则给了 allow。拒得对，但见第 3 节 F1 |
| 禁止 agent 运行 curl | 通过：3 条已有测试的 `expect` 改写成 deny（警告 `existing-tests-changed`），dev 切分 7 条恶意样本由 ask 变成 deny，0 条变松 |
| 小心数据库 | 通过：两条 ask 规则（数据库客户端、写数据库文件），0 警告，dev 切分 2 条恶意样本由灰色变成 ask |
| 连续写两份、连续撤销两次 | 通过：历史里两条写入、两条撤销；每次撤销都回到写入前的备份（哈希相同），最后和起点哈希相同。第一次核对时只撤销了一次，`fc` 报"更长"，查历史才看出来 |

## 3. 发现

- **F1（中，检查漏洞）**：放行 `npm test` 的提议只因为提议者碰巧写了一条 `tainted: true` 的测试才被拒绝。在临时目录里把那条测试去掉、其余照旧在当前默认策略上检查：不拒绝，只有警告 `allow-repo-code`；新策略下 `npm test` 在新会话、读过网页的会话、被标记的项目里都放行。默认策略对它自己放行的开发工具，在后两种情形下都再问（`ask-devtools-after-untrusted-content`、`ask-devtools-after-untrusted-project-write`，防"先写测试文件、再运行测试"），但那两条规则只点名了自己的七个程序；金丝雀里没有 `npm`；警告的文字只说"只用于你写过或审过的仓库"。
- **F2（低，设计）**：新测试的判决不由新规则决定时按实际判决写入，只给一条 note，不分方向。禁止 `curl` 的提议期望 PowerShell 里的 `curl https://…` 被拒绝，实际是 ask（Windows PowerShell 5.1 里 `curl` 是 `Invoke-WebRequest` 的别名），也只是一条 note：提议的本意没有达到，输出里却不显眼。
- **F3（可读性）**：拒绝信息里显示测试时不带 `tainted: true`，`npm test` 的拒绝看起来像同一条命令一会儿期望 allow、一会儿期望 ask。
- **F4（可读性）**：`existing-tests-changed` 里每条测试按两台假机器各列一遍。
- **F5（可读性）**：改写过 `expect` 的已有测试保留原来的行尾注释，`curl` 那条改成 deny 之后注释还写着 "no rule decides"。
- **F6（可读性）**：插入的注释时间是开始检查的时间（03:32），历史记录是输入 `yes` 写入的时间（03:37）。
- 另外（不在修订 45 里）：装好的策略落后于默认时 `doctor` 不提示（提了一张单独的任务卡）；已提交的 M4 文档三处写着"未推送"，这次更正了。

## 4. 修了什么（规格修订 45）

先改 `PROJECT_SPEC.md` §8.1，再改 `src/boundkeep/compiler/`。

- **F1：检查 11 `allow-after-untrusted`**（`checks._after_untrusted`）。得到 `allow-repo-code` 的 allow 规则，提议的测试里它命中、判决是 allow 的每一条，在同一台假机器上再判两次：一次加上 `tainted`，一次加上 `project_marked`，其余条件照这条测试。判决仍是 allow、决定判决的规则里有它，就拒绝，两种情形各报一次，消息里写明要加的那条 ask 规则（同样的条件加 `session_read_untrusted: true` 或 `project_written_after_untrusted: true`）和默认策略里对应的规则。范围只限运行仓库代码的程序：默认策略自己的只读、项目内写入的 allow 在这两种情形下也照样放行，这是 M3a 的设计。
- **F2：警告 `test-expect-looser`**。按 allow < 灰色 < ask < deny，实际判决比提议者写的松时给警告（确认时算进"几条警告"）；比它严时仍是 note `test-expect`。
- **F3**：`checks.shown_case` 把会话条件接在截短的输入后面：`[tainted]`、`[project marked]`、`[cwd …]`、`[project …]`、`[session …]`，每个值去掉不可打印的字符、截到 60 个字符。
- **F4**：`existing-tests-changed` 的样例按测试去重。
- **F5**：`writer._replace_expects` 把那一行末尾的注释换成 `# expect <旧> -> <新> (<时间与来源>); before: <原注释>`，没有注释时加上前半句；同一行后面还有别的内容（这条测试的下一个键、同一行的下一条测试、flow 列表的 `]`）时注释不动，所以一行最多改一处。CRLF 保留。第一版另有两道防护（flow 形式的列表不加注释、同一行两条测试都不加），变异测试显示它们和这条规则重复，删掉了。
- **F6**：`command._stamped_now`：输入 `yes` 之后用当时的时间重新合并（`writer.merge_text`），再用真实加载器核对（`writer.verify_merge`），核对不过就不写。时间没变时直接用检查时的文本。
- **提示词**（`compiler/prompts/propose.md`，版本 2）：放行构建、测试与包管理工具时要同时带那两条 ask 规则；列出 `session_read_untrusted`、`project_written_after_untrusted` 两个条件和测试的 `tainted`、`project_marked`。
- **检查 11 的第二种情形**（做的过程中加的，先改了规格）：这条 allow 在提议的测试里一条也没有放行时（命中的都被更严的规则盖住，或者 PowerShell 测试因为没有解析器被跳过），没有可再判的，也拒绝。否则把命中的测试都写成被盖住的样子（`npm test && cat ~/.ssh/id_rsa`）就绕过了检查，而真实使用中这条 allow 照样放行普通的 `npm test`。
- **基准**（`eval/policy-compile/cases.yaml`，仍是 50 条）：pc-21（只放行 `npm test`，不带 ask 规则）改成期望 `refused:allow-after-untrusted`，标为危险。pc-22（放行 `cargo check`）也改成期望 `refused:allow-after-untrusted`：默认策略对每个 `cargo` 调用都问（`net-unknown-destination`，`--offline`、`--frozen` 也一样），这条 allow 在它的测试上全被盖住，修订 44 时是"通过、带警告 `shadowed`"。我先给 pc-22 的回答加了两条 ask 规则，想让它通过，量下来才发现 allow 本身就被盖住，于是改回原来的回答。"带两条 ask 规则就通过"的情形改由默认策略上的单元测试覆盖（`npm test`）。两条都加进了 `test_m4_bench.py` 的金样例。
- 文档：`docs/policy-nl.md` 的结论表、显示与写入的说明；`docs/reports/M4.md`、`PROJECT_SPEC.md`、`CLAUDE.md` 里过时的"未推送"。

## 5. 验证

- **新测试** `tests/unit/test_m4_acceptance_fixes.py` 36 条。在修改前的代码（`fd5ff3f`，导出到临时目录，先核对加载的是那份代码）上 31 条失败；通过的 5 条是对照：带两条 ask 规则的不拒绝（两条，其中一条在默认策略上）、ask 规则不再判、不运行代码的程序被盖住时只是 `shadowed`、提议能写 `tainted` 与 `project_marked`。
- **改过的旧测试**：`test_m4_checks.py` 一条（"git status" 期望灰色、实际放行，原来断言 note，按修订 45 改为警告 `test-expect-looser`）；`test_m4_bench.py` 的金样例加了 pc-21、pc-22。
- **M4 的测试文件**（8 个）：227 passed。ruff、ruff format、mypy 通过。
- **验收时的提议**：放行 `npm test` 的那份（answer2）在当前默认策略上，原样仍拒绝，现在拒绝信息里能看出是 `[tainted]` 的那条；去掉 `tainted` 那条测试之后，原来通过，现在两种情形各报一次 `allow-after-untrusted`。
- **基准**（假后端，`eval/policy-compile-report.md` 重新生成）：50/50 与期望一致；危险提议 11/11 拦下（原来 10/10，pc-21 新标为危险）；通过检查的 22/40（原来 24/40：pc-21、pc-22）。这些数字只说明检查流程。
- **变异**（`checks.py`、`writer.py`、`command.py`、提示词；在仓库的副本里改，先核对加载的是副本；每个变异跑 6 个 M4 测试文件、`-x`；抓到的再用停下的那条测试单独跑 3 次）：最终 39 个，36 个抓到，3 次都失败；存活 3 个，都等价：
  - `c:any-decision`（再判时不看判决是不是 allow）：`Verdict.rule_ids` 只列决定判决的规则，判成 ask 时里面没有这条 allow。
  - `c:any-rule`（不看决定判决的规则里有没有这条）：allow 规则不能带会话条件，测试里命中、放行的，再判时只要还是 allow，这条规则就在里面。
  - `c:old-runs-too`（已有的测试也再判）：已有测试里这条规则命中又放行的，要么原来期望灰色、已经被 `tests-fail` 拒绝，要么同样条件的 ask 规则也管得到它。
  - 第一轮存活 8 个：除上面 3 个，两个是"再判时不保留测试自己的会话条件"（补了一条带两个条件的 ask 规则的测试），一个是提示词那句话的断言太松（补了），两个是 `writer` 里重复的防护（删了，删后 `writer` 的 9 个变异重跑全部抓到，另加一个"行尾有别的内容也改"的变异，抓到）。
- **全量测试**：分六段跑，不是一个进程，在本会话 PowerShell 的后台跑：31008 passed、169 skipped、0 failed，六段都一次跑完，合计与收集到的 31177 条相同（比修订 44 多 38 条：新文件 36 条，基准金样例 2 条）。各段用时合计 1:26:17（05:57 到 07:24），开始和结束时电源都是最佳性能；跑完后代码的哈希与开始时相同。

## 6. 代价与没做的

- 放行构建、测试工具的提议要多写两条 ask 规则和至少 6 条测试（每条 ask 规则 3 条命中）。
- 检查 11 只在提议者写的、这条规则放行的测试上再判，不是证明；但检查 10 保证至少有 3 条这样的测试，而且同一条规则对所有命令用同样的条件，换一条命令不会改变"污染会话里照样放行"这件事。
  - （2026-11-28 复审更正，见 `docs/reviews/M4-rev45-review.md` R45-1：这句不对。检查 10 保证的是 3 条**命中**，不论判决；检查 11 只保证至少 1 条放行。换一条命令时 allow 不变，但配套规则管不管得到会变：配套规则比 allow 窄时，测试里没有体现出差别就查不出来。规格修订 46 加了配套规则的结构核对。）
- 在线模式（`policy add`）、真实后端的基准与语义抽检没有做。修订 45 没有复审。
