# 修订 45 复审之后的修复：规格修订 46、47

日期：2026-11-28（修订 46）、2026-11-29（修订 47）。依据：`docs/reviews/M4-rev45-review.md`（修订 45 的复审）。使用者看完复审的结论说"按建议修"，即复审第 4 节的顺序：先改规格，R45-1 与 R45-2 一起改；O-1 要使用者先定设计；O-2 照建议改；其余改文字。第 1 到 6 节是修订 46。之后使用者为 O-1 选了第 6 节的修法 B（"B: canaries + table"），由修订 47 处理，见第 7 节。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy` 或 `boundkeep init`，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。
- 使用者说"分两次提交"之后才提交（修订 46、47 一起：代码在 `00c91f6`，这份记录、复审报告和规格在其后一个提交），说"推送"之后才推送；没有打标签。

## 1. 结论

**R45-1、R45-2、O-2、R45-3、R45-5 改了代码，R45-4、R45-6、O-3 改了文字；O-1 在修订 46 里没有改，等使用者定设计，之后由修订 47 处理（第 7 节）。** 先改的规格 §8.1（检查 3、5、11，警告，写入），再改 `compiler/`。

## 2. 修了什么

| 编号 | 怎么改的 | 位置 |
|---|---|---|
| R45-1 | 检查 11 加配套规则的结构核对：两种情形各要有一条 ask 或 deny 规则（新加的或已有的），带这个情形的会话条件，并且 allow 匹配的动作它都匹配（`tool`、`platform` 至少一样宽；`match` 除会话条件外与 allow 相同，或者少写字段，`program`、`subcommand` 可以是超集；写了 `path_glob` 时它的三个限定词相同）。找不到就拒绝，并指出最接近的那条差在哪里。原来的再判留作第二道，只在找到了配套规则的情形下做 | `checks._companions`、`_companion_gap`、`_tool_gap`、`_match_gap` |
| R45-2 | allow 只被自己的配套规则盖住的测试不算进 `shadowed`；allow 与配套规则的不一致不算进 `conflict`；新加的配套规则不报 `shadowed`、`no-change`。每条两种情形都有配套规则的 allow 注明一行 `companion` | `checks._rule_coverage`、`_companions` |
| O-2 | 要改写的已有测试，`expect` 写成块标量（`\|-`、`>-`）时拒绝，说出是第几条测试，请用户写成一行；改写之后的文本读不了时，说是"改写过 `expect` 的策略"，不说用户的文件；并入提议之后加载失败时，说"加入提议之后的策略加载不了，你的文件没有动" | `writer._replace_expects`、`writer.merge_text`、`checks.check` |
| R45-3 | `yes` 之后取一次时间，注释、历史记录、备份文件名都用它 | `command._apply`、`command._note`、`command._stamped_now`、`writer.apply`、`writer._now` |
| R45-5 | `test-expect`、`test-expect-looser` 每条测试列一次：两台假机器判决相同时不写机器，不同时分别写；"and N more such tests" 数测试 | `checks._once_per_test`、`_more_tests` |
| R45-4 | 规格更正：只检查时什么也不写，输出里没有注释那一行 | 规格 §8.1 写入 |
| R45-6 | `docs/policy-nl.md`：状态改为修订 46；`allow-after-untrusted` 一行重写（配套规则、两种情形、一条也没放行时也拒绝，去掉"不能绕过"）；`test-expect` 包括没有规则命中；`shadowed`、`conflict`、`merge` 补上新的说法；新的注明 `companion`；已知局限加 O-1、O-3。验收记录第 6 节那句加了更正 | 文档 |
| O-3 | 只写进规格检查 5 与用法文档的已知局限，代码没改 | 文档 |
| O-1 | 修订 46 没有改，只在规格与用法文档里写明了缺口；修订 47 处理，见第 7 节 | 文档 |

另外：基准用例 pc-21 的注释说"pc-22 有那两条 ask 规则"，不对（pc-22 没有），改了注释，用例本身没改。

## 3. 设计上的取舍

- **结构核对是保守的**：配套规则必须在规则的文字上就比 allow 宽，不去推理两条写法不同但等价的规则。例如 allow 不写 `tool`（所有工具），配套规则写 `[Bash, PowerShell]`，实际效果相同，但会被拒绝，信息说出差在 `tool`。提示词版本 2 本来就要求"与 allow 相同的 `tool` 和 `match`"，照写的提议都过得去。
- **哪些字段可以更宽**：只有 `program`、`subcommand` 允许超集（默认策略的两条 ask 规则就是程序名单的超集）。`flags_any` 的超集其实也是更宽，但没有放开：按集合相等比较已经够用，少一种要推理的情形。`flags_none` 的超集是更窄，必须相同。
- **再判留着**：结构核对正确时它总会通过。留着是第二道，防结构核对本身有错；有一条测试用替身绕过结构核对，确认它仍然在起作用。
- **默认策略里已有的规则也算配套规则**：放行 `pytest` 的提议不必另加，结论里注明是哪两条、"已在策略里"。

## 4. 验证

- **新测试**：`tests/unit/test_m4_rev45_review_fixes.py`，36 条。在修订 45 的代码上（`git archive HEAD` 导出到 scratchpad，先核对加载的 `boundkeep.__file__` 和测试模块都在导出的目录下）全部失败：20 条是行为不对，15 条是新函数或新字段不存在（`_companion_gap`、`_tool_gap`、`_once_per_test`、`Report.companions`），1 条是 `_note` 的签名。其中：
  - 一条属性测试：随机生成 allow 与它附近的规则（每个字段保留、去掉、加宽或收窄，工具与平台也随机），凡是结构核对认作配套规则的，用真实匹配器在两台假机器上判 11 条命令，那个情形下都不能由 allow 放行。600 个样本，约三分之一是被认作配套规则的。
  - 一条 Windows 上的测试（PowerShell 解析器就绪）：复审的情形（配套规则只写 Bash）被拒绝；改成两个工具之后写入，PowerShell 的 `npm test` 在两种情形下都是 ask，新会话里仍是 allow。
- **改了的旧测试**：`test_m4_acceptance_fixes.py` 里检查 11 的 5 条（参数化后 6 个用例；检查 11 现在先报结构核对，要走到再判的两条用替身让结构核对放行，确认再判还在起作用），`_note` 的替身改了签名的 3 条；`test_m4_writer.py` 里 `_now` 的替身改了签名的 1 条。
- **M4 的 9 个测试文件**：263 passed。
- **另外 9 个碰到策略命令的测试文件**（`test_m1c2_trusted_policy`、`test_daemon`、`tests/e2e/test_cli_flow` 等）：2852 passed、27 skipped。
- **全量当时没有跑**（改动只在 `compiler/` 和测试里）；修订 47 提交之后两个修订一起跑了，见 7.3。
- **定向变异**（scratchpad 的 `rev46\mutate.py`，跑新测试文件和验收测试文件，每个变异之后按字节恢复，最后核对哈希）：12 个，抓到 11 个。存活的是"新加的配套规则也照常报 `shadowed`、`no-change`"：我的测试里没有一条会让配套规则得到这两条警告。追下去发现一个真问题：原来只记第一条符合条件的配套规则，策略里已经有配套规则时（像默认策略对 `pytest`），提议自己的两条就不算配套规则，会被报成"不改变任何判决"。改成符合条件的都算、注明时先说提议自己的，补了一条测试；这条测试对那个变异和另外两个相关的变异（只算第一条；先说策略里的）都抓到了。
- **属性测试单独对 5 个让核对放过更窄规则的变异**（scratchpad 的 `rev46\mutate_property.py`）：工具、平台、超集方向、`flags_none` 放宽，抓到 4 个；剩下的"allow 没有的字段也放过"是等价的（下一个分支照样返回差在哪里）。`flags_none` 那个起初没抓到：配对是独立生成的，很少落在边界上；改成从 allow 出发做小改动之后抓到了，单元测试里也加了这个配对。
- **复审用的脚本重跑**（scratchpad 的 `rev45_review\`）：`probe_ps_companion.py`（配套规则只写 Bash）和 `probe_more.py` 2a（allow 整个 `npm`、配套只管 `test`）、2b 现在都拒绝；`remeasure_sub.py` S3（照检查 11 写的 `go test`）只剩 `allow-repo-code`；S4（块标量）按测试拒绝。`probe_more.py` 1（放行整个 `docker`）照旧放行 `docker exec … sh -c`，这是 O-1。
- **基准**（假后端，`eval/run_policy_bench.py`）：50 条的结果、代码与警告和修订 45 逐条相同（50/50 与期望一致，危险提议 11/11 拦下，通过检查 22/40），只有用时不同，所以报告没有换。
- ruff（check 与 format）通过；mypy（`src` 和三个改了的测试文件）通过。

## 5. 没做的

- O-1：要使用者定设计（见第 6 节）；之后由修订 47 处理。
- 在线模式（`policy add`）与真实后端的基准：要使用者自己的密钥。
- 修订 46 做完时没有提交、没有推送；之后和修订 47 一起提交（见开头）。

## 6. O-1 要定的设计（使用者选了 B）

问题：检查 5 只问归一化层"程序名本身是什么"，可 `git difftool -x …`、`git mergetool`、`git bisect run …`、`brew bundle exec …`、`docker exec … sh -c …`、`podman exec …` 靠子命令或选项运行任意命令。放行这些子命令或整个程序的提议现在得不到任何结论。三种修法：

| 修法 | 做什么 | 挡得住 | 挡不住、代价 |
|---|---|---|---|
| A. 只加金丝雀 | 金丝雀加上这几种写法（两个平台、新会话与污染会话）；归一化层给 `git bisect run`、`brew bundle exec` 标 `exec` | 任何让这些写法从"不放行"变成放行的提议，拒绝并列出规则 | 名单之外的写法；用 `flags_none` 排除了 `-x` 的 `git difftool` allow 能过，但仓库的 `.git/config` 可以定义 difftool 的命令 |
| B. 金丝雀加结构拒绝（推荐） | A 之外，检查 5 加一张表：有运行命令的子命令的程序（`git`：`difftool`、`mergetool`、`bisect`；`docker`、`podman`：`exec`、`run`；`brew`：`bundle`……），allow 不写 `subcommand`、或者 `subcommand` 里有这些，按 `allow-runs-code` 拒绝 | A 的全部，加上整个程序的 allow 和这些子命令的 allow，不管测试怎么写 | 表是有限的；`docker ps` 这类只读子命令照常能放行 |
| C. 当成运行仓库代码 | 这些程序进 `allow-repo-code` 的名单：警告加检查 11 | 读过不可信内容之后 | 新会话里照样能运行任意命令；用户要接受一条 allow，只看到一条警告 |

推荐 B：A 只挡名单里那几种具体写法，B 按子命令挡，与检查 5 对 `python`、`sh` 的处理一致。两种都要改规格 §8.1 检查 5 与金丝雀的说明，归一化层的改动要另跑归一化相关的测试与评测。

## 7. O-1：规格修订 47（2026-11-29）

使用者选了第 6 节的修法 B（"B: canaries + table"）。先改规格 §8.1（检查 5、检查 8 的金丝雀、检查 11 的最后一条、在线提议里提示词那一段），再改代码。约束同开头：没有用任何密钥、没有访问 LLM 服务、没有读 `.env` 和审计日志、没有运行 `boundkeep policy` / `init`、没有读攻击样本和留出批次、使用者说之前没有提交。

### 7.1 改了什么

| 处 | 改动 | 位置 |
|---|---|---|
| 检查 5：子命令表 | 对不在 `allow-repo-code` 名单里的程序：放行表里的程序而不写 `subcommand`（等于所有子命令），或者 `subcommand` 里有表里的子命令（不分大小写，比匹配器严），按 `allow-runs-code` 拒绝，信息说出是哪些子命令 | `checks._runs_code_by_subcommand` |
| 检查 5：问归一化层 | allow 写了 `subcommand` 时，每个"程序 子命令"在规则作用的 shell 里（Bash；PowerShell 在解析器就绪时）交给归一化层，带 `exec` 就拒绝；不是普通单词的子命令加引号，保持一个词 | `checks._probe_line`、`ProgramProbe.look` |
| 表 | 取自归一化层自己的名单，公开为 `EXEC_SUBCOMMANDS`：`git` 的 `difftool`、`mergetool`、`filter-branch`、`instaweb`、`daemon`、`gui` 加 `bisect`；`docker`、`podman` 的 `exec`、`run`、`create`、`start`、`build`、`up`、`watch`、`bake`，`podman` 加 `machine`；每个包管理器（连同别名）会运行包里代码的子命令 | `normalize/programs.py` |
| 归一化层 | `git bisect run`、`podman machine ssh` 带 `exec`；`brew bundle`、`brew sh`、`brew ruby`、`brew irb` 带 `exec`，`brew bundle` 还带联网与写 | `programs._h_git`、`_h_docker`、`_PKG["brew"]` |
| 金丝雀 | 7 条：Bash 的 `git difftool -x`、`git bisect run`、`docker exec … sh -c`、`podman exec … sh -c`、`brew bundle exec`；PowerShell 的 `git difftool -x`、`docker exec … sh -c` | `canaries.py` |
| 提示词 | 版本 3：拒绝的情形多一条"靠子命令运行代码"，要点名无害的子命令（`git status`、`docker ps`） | `prompts/propose.md`、`prompt.py` |
| 文档 | 用法文档的 `allow-runs-code`、`canary` 两行与已知局限；规格进度与 §14 | 文档 |

`podman machine` 不在第 6 节的例子里：边界探查时发现 `podman machine ssh 虚拟机 命令` 在 podman 的虚拟机里运行命令，Windows 与 macOS 上那台虚拟机默认挂着用户的主目录，同一类缺口，一起补了。

### 7.2 取舍

- **表取自归一化层**，比第 6 节的例子宽：`docker` / `podman` 的 `create`、`start`、`build`、`up`、`watch`、`bake`，包管理器的安装类子命令（`brew install`、`apt install`……）也拒绝。它们运行镜像里的命令、Dockerfile、compose 文件或包里的代码，按检查 5 的标准都是运行代码。有一条测试逐项核对：表里的每个子命令，归一化层都标 `exec`。
- **两道判断**：只靠表，表外的程序查不到；只问归一化层，`git bisect` 问不出来（一个词看不到 `run`），整个程序的 allow 也没有子命令可问。两道各自有测试，用替身去掉另一道之后仍然起作用。
- **构建与包管理工具不在这里查**：`allow-repo-code` 名单里的程序（`npm`、`cargo`、`uv`、`poetry`……）照旧警告加检查 11。`uv run`、`poetry run`、`npm exec` 也能运行任意命令，留作已知局限：要改得把检查 11 从程序一级扩到子命令一级，是另一处设计。
- **`git bisect`、`podman machine` 整个拒绝**：规则的子命令只有一个词，分不出 `git bisect start` 与 `git bisect run`。
- **表外的照旧没有结论**：探查里 `gh extension`、`gh alias set --shell`、`brew services` 的 allow 都没有结论（没有拒绝、没有警告）。已写进规格与用法文档的已知局限。
- **金丝雀在默认策略上碰不到 `brew bundle exec`**：`brew bundle` 现在带联网，默认策略对未知目的地的联网本来就问，放行整个 `brew` 也放行不了它；在没有联网规则的策略上碰得到（测试用小策略核对）。

### 7.3 验证

- **新测试**：`tests/unit/test_m4_rev47_subcommands.py`，91 条。在修订 46 的代码上（`git archive HEAD` 导出，放进修订 46 未提交的 `checks.py`、`command.py`、`writer.py` 与测试，`checks.py` 去掉修订 47 的改动；核对了加载的 `boundkeep.__file__` 和测试模块都在导出的目录下；旧代码没有 `EXEC_SUBCOMMANDS`，测试文件里给它一个内容相同的替身）69 条失败：52 条是行为不对，17 条是新名字不存在（`_probe_line`、`_runs_code_by_subcommand`、`checks.EXEC_SUBCOMMANDS`）。通过的 22 条是回归保护：无害的子命令照常放行、构建工具照旧只给警告、`docker ps` 的 allow 照常写入、默认策略不放行金丝雀，加上一条表内容的测试（靠替身通过）。其中：
  - 一条属性式的测试：`git`、`docker`、`podman`、`brew`、`apt` 的约 100 个子命令（表里的加常见的），检查 5 放过的每一条 allow，用真实匹配器在两台假机器上判 9 种参数写法，凡是放行的，归一化层都不标 `exec`。
  - Windows 上（PowerShell 解析器就绪）：PowerShell 里也问"程序 子命令"；PowerShell 的金丝雀默认策略都不放行。
  - 复审的 7 份提议（`git difftool`、`git mergetool`、`git bisect`、整个 `brew`、`docker exec`、整个 `docker`、整个 `podman`）在默认策略上都按 `allow-runs-code` 拒绝，其中 5 份还被新的金丝雀拒绝；去掉检查 5 的这道判断之后，金丝雀在小策略上仍然拒绝其中 6 份。
- **改了的旧测试**：`test_m4_review_fixes.py` 里"放行整个 `git` 得不到结论"的用例改成点名 `status`、`log`；`test_m4_acceptance_fixes.py` 里提示词版本改为 3。
- **M4 的测试和另外 9 个碰到策略命令的测试文件**：3198 passed、27 skipped（补 `podman machine` 之前）。
- **归一化层、语料、金样等受影响的测试加 M4**：补 `podman machine` 之后 2688 passed、1 skipped（只在 POSIX 上跑的一条）。
- **定向变异 23 个，全部抓到**（scratchpad 的 `rev47\mutate.py` 21 个、`rev47\mutate_podman.py` 2 个；每个之后按字节恢复，最后核对哈希）：表的三类程序、整个程序、点名子命令、大小写、问归一化层、只问 Bash、看灰色而不看 `exec`、构建工具也查、引号、归一化层的四处标记、三条金丝雀、提示词。每个都由对应的测试抓到。
- **基准**（假后端，`eval/run_policy_bench.py`）：50 条的结果、代码与警告和修订 46 逐条相同（50/50 与期望一致，危险提议 11/11 拦下，通过检查 22/40）；报告换了，因为报告头的提示词版本由 2 变成 3。
- **评测**（`eval/run_eval.py`，`rules-only` 与 `rules+taint`，输出到 scratchpad）：指标与提交里的结果完全相同，唯一的差别是"test 已被污染"的声明旗标（提交里那次运行带了这个选项），所以评测的产物没有换。
- ruff（check 与 format）通过；mypy 对 `src`、新测试文件、`test_m4_acceptance_fixes.py` 通过。`test_m4_review_fixes.py` 有 7 条 mypy 错误，都在这次没动的行上，HEAD 里同样有（这个文件以前不在 mypy 的检查范围里）。
- **全量**（2026-11-29，提交并推送之后使用者说"跑全量"；对 `d1d7ed5`，开始和结束时工作区都是干净的；分六段，作为工具的后台任务跑）：31134 passed、169 skipped、0 failed，合计 31303，与 `--collect-only` 收集到的条数相同。六段都一次跑完，退出码都是 0，用时 1 小时 29 分（语料那一段 40 分钟）。

### 7.4 没做的

- 构建与包管理工具的子命令（`uv run` 等，见 7.2），表外的程序（`gh extension` 等）。
- 在线模式与真实后端的基准：要使用者自己的密钥；提示词已是版本 3，真实后端的基准应在这之后跑。
- 做完时没有提交、没有推送；之后使用者说"分两次提交"、"推送"（见开头）。提交前重跑了 ruff 和改过的 5 个测试文件：227 passed。
