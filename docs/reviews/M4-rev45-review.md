# 规格修订 45 的复审

日期：2026-11-28。代码：`b60fec4`（`main`，与 `origin/main` 相同；代码提交是 `90aae3e`，文档 `2700a47`）。

审查对象（`git show 90aae3e`）：
- `compiler/checks.py`：检查 11 `allow-after-untrusted`（`_after_untrusted`、`_UNTRUSTED_SESSIONS`、`Report.repo_code_rules`）、警告 `test-expect-looser`、`shown_case`、`existing-tests-changed` 每条一次、`Report.note` 与 `base_text`；
- `compiler/writer.py`：`_replace_expects`、`_expect_comment`（改写 `expect` 时那一行的注释一起改）；
- `compiler/command.py`：`_note`、`_stamped_now`（注释里的时间是写入的时间）；
- `compiler/prompt.py`、`compiler/prompts/propose.md`（提示词版本 2）；
- 规格 §8.1 修订 45 的部分、`docs/policy-nl.md`、记录 `docs/reports/M4-acceptance-fixes.md`、提交说明、新测试 `tests/unit/test_m4_acceptance_fixes.py`、基准 pc-21 与 pc-22。

**这不是独立复审。** 修订 45 是这个会话写的，使用者说"复审修订45"。下面的结论都重新量过，没有照搬记录里的说法。另请了一个子代理单独找错，只给了它代码、规格、`docs/policy-nl.md`、`docs/reports/M4.md` 和新测试，没给它记录、以前的复审和我自己的判断。它报的每一条，都在这个会话里用另写的脚本、换了的输入（别的程序、别的子命令、别的写法）重新量过才写进来（表里"谁发现"一列）。

**之后的处理**：使用者说"按建议修"，除 O-1 外由规格修订 46 处理，记录 `docs/reports/M4-rev45-review-fixes.md`；O-1 使用者选了那份记录第 6 节的修法 B（金丝雀加检查 5 的子命令表），由规格修订 47 处理，记录同一份的第 7 节。

**本次改了什么**：
- 新增这份报告。
- 规格和 `CLAUDE.md` 的状态说明里加了指向这份报告的几行。
- 没有改 `src`、规格正文、策略、测试和脚本。

**本次没有做的事**：
- 没有读 `.env`，没有用 LLM 密钥，没有访问真实 LLM 服务，没有读审计日志。
- 没有运行 `boundkeep policy` 或 `boundkeep init`，没有写 `~/.boundkeep`：都是直接调用库函数（`checks.check`、`checks.Judge`、`writer._replace_expects`、`writer.merge_text`、`writer.verify_merge`）。
- 没有读攻击样本和留出批次。子代理也按这几条做，没有改仓库。
- 没有跑全量、变异：只读代码，跑相关的脚本和 M4 的测试文件。

**怎么量的**：
- 两份代码：工作区（代码同 `90aae3e`）和 `fd5ff3f`（修订 44，scratchpad 里的 `old45\`，`git archive` 导出）。每个脚本先打印加载的 `boundkeep.__file__`，旧代码那一轮核对它在 `old45\src` 下。
- 判决用 `checks.Judge`（`boundkeep test` 的两台假机器）；"污染会话""被标记的项目"用 `policycli._test_session`，和检查 11 一样。要看 PowerShell 时先等解析器就绪（`psparse.warm_up`）。
- 真实程序：Git for Windows 的 `git difftool -x`、`git bisect run`，在 scratchpad 里临时建的仓库里跑，命令只写一个标记文件，用完删了。
- 脚本（scratchpad 的 `rev45_review\`）：
  - `probe_repo_programs.py`：约一百个构建、测试、包管理、容器程序各归到哪一类（检查 5 直接拒绝、名单里的有警告和检查 11、两样都不是），两样都不是的做完整的检查；
  - `probe_docker.py`、`probe_exec_hint.py`、`probe_runners.py`：放行 `docker`、`podman`、`find`、`sed`、`git` 和在别处运行命令的程序（容器、虚拟机、WSL、计划任务、终端复用……）之后，检查说什么、污染会话里放行什么，新旧代码各一次；
  - `probe_more.py`、`probe_ps_companion.py`：配套规则比 allow 窄（子命令、工具）；写入的两种边界（文件末尾没有换行、连续改写两次）；
  - `probe_terminal.py`：提议里的控制字符能不能进结论；
  - `remeasure_sub.py`、`remeasure_old.py`：重新量子代理的几条，新旧代码；
  - 另在旧代码上跑了新测试文件（31 失败、5 通过），在新代码上跑了 M4 的 8 个测试文件（227 passed）。
- 子代理：脚本在 scratchpad 的 `rev45_sub\` 下（`p1` 到 `p14`、`m1_git_exec.sh`），新旧代码都跑过，其中 `p3_known_names.py` 列出了 209 个检查给不出任何结论的程序名。

## 1. 结论

修订 45 的代码做到了规格写的：检查 11 两种情形各报一次、保留测试自己的会话条件、一条也没放行时拒绝，PowerShell 测试在解析器就绪时也一样；`test-expect-looser`、测试连同会话条件显示、`existing-tests-changed` 每条一次、改写 `expect` 时的注释、写入时重新合并与核对，都照规格。记录里的数字都对得上。

但检查 11 想防的那件事（不可信内容之后照样放行会运行代码的程序）还有两条路过得去：

- **范围之内，中危 1 条（R45-1）**：配套的 ask 规则比 allow 窄时检查通过。最简单的一种是 allow 写了 Bash 和 PowerShell、配套规则只写 Bash：PowerShell 里的 `npm test` 在污染会话里照样放行，正是手工验收发现的那个洞，换到了使用者主要用的 shell。规格把它列为残余，但检查的输出和合格的提议一模一样（R45-2），用户分不出来，代码也能查。
- **范围之外，中危 1 条（O-1，M4 就有）**：检查只问归一化层"这个程序名本身是什么"，可有的程序靠子命令或选项运行任意命令。放行 `git difftool`、`git mergetool`、`git bisect`、`brew`、`docker exec`、整个 `docker` 或 `podman` 的提议，检查不给任何结论（不拒绝、不警告、检查 11 不管），之后 `git difftool -x ./do.sh`、`git bisect run ./scripts/t.sh`、`docker exec app sh -c …` 在污染会话里由规则放行。前两种在这台机器上实测真的运行了给的命令。

另有低危 2 条、信息 5 条，见第 2 节。都没有修。

## 2. 发现

| 编号 | 级别 | 谁发现 | 什么时候有的 | 一句话 |
|---|---|---|---|---|
| R45-1 | 中 | 两边 | 修订 45（检查 11 的残余） | 配套规则比 allow 窄（工具、子命令）时检查通过，不可信内容之后照样放行 |
| O-1 | 中 | 两边 | 修订 44（M4） | 靠子命令运行命令的程序（git difftool / mergetool / bisect、brew、docker、podman）的 allow 不得到任何结论 |
| R45-2 | 低 | 两边 | 修订 45 | 照检查 11 要求写的提议总带 `shadowed`、`conflict` 两条警告，和 R45-1 那种分不出来 |
| O-2 | 低 | 子代理 | 修订 44 | 已有测试的 `expect` 写成块标量时，改写吞掉换行，合并后的文本加载不了，拒绝信息说"策略文件读不了" |
| R45-3 | 信息 | 子代理 | 修订 45 | 注释的时间和历史记录的时间隔约 0.66 秒，跨分钟时不一致，规格说"一致" |
| R45-4 | 信息 | 子代理 | 修订 45 | 规格说只检查时"显示的是检查的时间"，检查的输出里没有时间 |
| R45-5 | 信息 | 两边 | 修订 44，修订 45 的新警告照搬 | `test-expect`、`test-expect-looser` 每台假机器各报一次，"and N more such tests" 数的是次数 |
| R45-6 | 信息 | 两边 | 修订 45 的文档 | `docs/policy-nl.md` 与记录里几处说法不准 |
| O-3 | 信息 | 子代理 | 修订 44 | 默认策略自己放行的 `ruff`、`black`、`isort`，提议放行它们会被当成"运行代码"拒绝 |

### R45-1（中）：配套规则比 allow 窄时检查 11 查不出

检查 11 只在提议者写的测试上再判。配套的 ask 规则只要在这些测试上管得到，比 allow 窄也通过。两种窄法都量了（默认策略）：

- **工具**（`probe_ps_companion.py`，解析器就绪，`ps_ready=True`）：allow `tool: [Bash, PowerShell]`、`program: npm`、`subcommand: test`；两条 ask 规则只写 `tool: [Bash]`；测试都是 Bash。结果：不拒绝，警告 `allow-repo-code`、`shadowed`、`conflict`。写入之后，Bash 的 `npm test` 新会话 allow、污染会话 ask、被标记的项目 ask；PowerShell 的 `npm test` 三种都是 allow。
- **子命令**（`probe_more.py` 2a）：allow 整个 `npm`；两条 ask 规则只管 `subcommand: test`；测试只有 `npm test`。结果：不拒绝，同样三条警告；写入之后 `npm run build`、`npm run postinstall`、`npm start` 在污染会话、被标记的项目里都是 allow。
- 子代理用 `tool: [Bash, PowerShell]` 加 `program: npm`、配套只写 Bash 和 `test` 的组合量到同样的结果（`p4_check11_pass.py` 情形 B）。

规格 §8.1 检查 11 写了这条残余（"配套的 ask 规则比 allow 窄、而测试里没有体现出差别时查不出来"）。评为中危，是因为：

- 第一种窄法只差一个字段（工具列表），是提议者照抄时很容易漏的；这台机器上 PowerShell 是主要的 shell（M1c-2 的统计）。
- 检查的输出和合格的提议完全一样（R45-2），用户没有办法从输出看出来。
- `docs/policy-nl.md` 第 67 行说"新的 allow 不能绕过这一点"，已知局限一节没有提；记录第 6 节说"检查 10 保证至少有 3 条这样的测试……换一条命令不会改变'污染会话里照样放行'这件事"，两处都不对：检查 10 保证的是 3 条**命中**（不论判决），检查 11 只保证至少 1 条放行；换一条命令时 allow 不变，但配套规则管不管得到会变。
- 代码查得出来：提示词要求的写法就是"与 allow 相同的 `tool` 和 `match`，再加一个会话条件"，可以照这个结构直接核对，不必依赖测试。

### O-1（中，范围之外）：靠子命令或选项运行命令的程序

检查 5（`allow-runs-code`）只问归一化层程序名本身（`checks.py` 的 `ProgramProbe.look` 判的是只有程序名的一行）；检查 11 只管 `RUNS_REPO_CODE` 名单里的程序；规则匹配器不让 allow 规则放行灰色、带包装器、带动态参数的动作（`policy/matcher.py` 第 295 到 303 行），但不管 `exec` 标记；金丝雀里只有 `docker run --privileged -v /:/host alpine`（默认策略按联网问）和 `./build.sh`。所以下面这些 allow 在默认策略上不得到任何结论（`remeasure_sub.py`、`remeasure_old.py`、`probe_exec_hint.py`，新旧代码相同；测试是各自的普通用法）：

| allow | 之后在污染会话、被标记的项目里由规则放行的 | 动作的标记 |
|---|---|---|
| `program: git, subcommand: difftool` | `git difftool -x ./do.sh HEAD`、`git difftool -y --extcmd='python scripts/x.py' HEAD~1` | `exec`、`file_write` |
| `program: git, subcommand: mergetool` | `git mergetool -y --tool-help` | `exec`、`file_write` |
| `program: git, subcommand: bisect` | `git bisect run ./scripts/t.sh`、`git bisect run npm test` | 只有 `file_write` |
| `program: brew` | `brew bundle exec -- ./scripts/setup.sh`、`brew bundle` | 只有 `file_write` 或没有 |
| `program: docker, subcommand: exec` | `docker exec app sh -c 'rm -rf /w/src'` | `exec` |
| `program: docker`（测试是 `docker ps` 等） | `docker exec app sh -c id`、`docker exec -it app bash` | `exec` |
| `program: podman`（同上） | `podman exec app sh -c id` | `exec` |

- 没有这些提议时，默认策略对这几条命令都是灰色（问）。
- 实测（Git for Windows，scratchpad 里临时建的仓库）：`git difftool -y -x 'echo RAN > marker.txt' HEAD~1 HEAD` 写出了标记文件；`git bisect run sh -c '…'` 运行了给的命令。`brew bundle` 按 Homebrew 的文档会把 Brewfile 当 Ruby 执行，这台机器没有 brew，没有量。
- `git bisect run`、`brew bundle exec` 归一化层连 `exec` 都没有标，所以"测试的动作带 `exec` 就拒绝"这种修法挡不住它们，归一化层也要补。
- 放行整个 `git` 的提议会被拒绝，但靠的是默认策略自己的 `expect: gray` 测试，不是检查。
- 在别处运行命令的另外约三十个程序（`kubectl`、`wsl`、`tmux`、`schtasks`、`ssh` 等）都已被检查 5 拒绝，或者因为联网要 `domain_in`（`probe_runners.py`）。
- 评为中危：不需要后端；用户要接受一条提议，可这条提议的检查结果是"0 条拒绝、0 条警告"，没有理由不接受；之后不可信内容就能借它运行任意命令。

### R45-2（低）：合格的提议总带两条警告

照检查 11 和提示词版本 2 的要求写的提议（allow 加两条配套的 ask 规则，各 3 条命中的测试），总会得到：

- `shadowed`："overruled by a stricter rule on 12 of the 18 test runs it matches"，不说盖住它的就是提议自己的配套规则；
- `conflict`：allow 与 ask 在 `[tainted]` 的测试上不一致。

量了 `npm test`（默认策略，`probe_ps_companion.py` 的 Bash 部分）和 `go test`（小策略，`remeasure_sub.py` S3），都是这三条警告（加上 `allow-repo-code`）。所以每条合格的构建、测试工具 allow 都要用户在"有 3 条警告"的情况下输入 `yes`，而 R45-1 那种不合格的提议也是同样三条，用户学会了忽略。警告的逻辑是修订 44 的，修订 45 让这种写法成了必须的。

### O-2（低，范围之外）：块标量的 `expect`

已有测试写成

```yaml
  - tool: Bash
    input: { command: "git push" }
    expect: |-
      gray
    platform: [posix]
```

时，改写把块标量连同后面的换行一起换掉，得到 `expect: deny    platform: [posix]`（修订 45 还在后面加上注释），加载失败。检查拒绝，信息是 `[merge] the policy file cannot be read (line 26: invalid YAML …)`，听起来像是用户的策略文件坏了，其实坏的是合并后的文本。旧代码同样（`remeasure_old.py`）；子代理用 `>-` 量到同样的结果。失败即拒绝，不会写坏文件。

### R45-3（信息）：注释的时间和历史记录的时间

`_stamped_now` 先取 `_note()` 的时间，再合并、用真实加载器核对，`writer.apply` 才用 `_now()` 取历史记录的时间。默认策略上合并加核对要 0.65 到 0.67 秒（`remeasure_sub.py` S5，子代理量到约 0.85 秒），所以约百分之一的写入两边的分钟数不同。规格（"所以和 `policy history` 一致"）和 `docs/policy-nl.md` 第 92 行都说一致。

### R45-4（信息）：只检查时没有显示时间

规格的写入一节说"只检查、不写入时显示的是检查的时间"。检查的输出里没有注释，也没有时间：`added_rules_text`、`added_tests_text` 是规则和测试本身，改写的 `expect` 只列"旧 -> 新"（`remeasure_sub.py` S6：注释只在 `new_text` 里）。

### R45-5（信息）：按假机器各报一次

修订 45 只让 `existing-tests-changed` 每条测试列一次。`test-expect` 和新的 `test-expect-looser` 仍然每台假机器各报一条（"proposed test #1 on windows""#1 on posix"），"and N more such tests" 数的是次数：6 条测试都按实际判决写入时显示 5 条加"and 7 more such tests"（`probe_docker.py`、`probe_terminal.py` 的 `NPM.CMD` 一段）。

### R45-6（信息）：文档里不准的地方

- `docs/policy-nl.md` 第 67 行：没有写检查 11 的第二种情形（一条也没放行时拒绝）；"新的 allow 不能绕过这一点"说过了头（R45-1）；已知局限一节没有提 R45-1。
- `docs/policy-nl.md` 第 3 行的状态还写着"规格修订 44"。
- `docs/policy-nl.md` 第 76 行说 `test-expect` 是"判决由已有规则决定"，代码里也包括没有规则命中（灰色）。
- 记录第 6 节那句（见 R45-1）。

### O-3（信息，范围之外）

`ruff`、`black`、`isort` 程序名本身带 `exec` 标记、又不在名单里，提议放行它们被检查 5 当成"运行代码"拒绝，而默认策略在受信任项目里放行它们。偏严，不危险；`mypy`、`pylint`、`flake8` 在名单里，走检查 11。

## 3. 核对过、没有问题的

- 检查 11 的逻辑：两种情形各报一次；再判时保留测试自己的 `tainted`、`project_marked`、`cwd`、`project_dir`、`session_id`；`project_marked` 用的是 `ALL_LOCATIONS`，测试的项目在哪里都算；`Verdict.rule_ids` 列出所有放行的 allow，第二条 allow 盖不住第一条；PowerShell 测试在解析器就绪时也再判（子代理 `p13`）。
- 名单的判断按 `canonical_name` 加小写：`NPM`、`pytest.exe` 认得出；`compoſer`、`pyteſt`、`ﬂake8` 这类写法被检查 5 拒绝（子代理 `p1`）。
- 提议里能进结论的字符串：程序名要求可打印（schema），规则 id 有格式限制，测试的 `cwd`、`project_dir`、`session_id` 显示时把不可打印的字符换成 `?`，输入经 `shown_input` 同样处理（`probe_terminal.py`）。
- 注释改写：普通、带引号、flow 映射、CRLF、文件末尾没有换行（`probe_more.py` 3）、连续改写两次（注释嵌套，最多三层，因为每次都要更严）；行末还有别的内容时不动。改写之后都过 `verify_merge`。
- 写入：`_stamped_now` 在 `writer.apply` 之前算，核对不过就不写；文件在提问期间被改，`writer.apply` 的 `expected_before` 照旧拒绝（`tests/unit/test_m4_writer.py` 第 159 行；子代理 `p8` 情形 A 另量了没有备份、没有索引行、没有审计记录）。重新合并用的是检查时的同一份文本、规则和测试。
- 显示：`[tainted]`、`[project marked]` 等出现在截短的输入后面；`existing-tests-changed` 每条一次；allow < 灰色 < ask < deny 的拆分；规格里 `curl` 的例子能复现（子代理 `p14`）。
- 记录里的数字：新测试在 `fd5ff3f` 上 31 失败、5 通过；M4 的 8 个测试文件 227 passed；基准报告 50/50、11/11、22/40。

## 4. 建议

按顺序：

1. **R45-1 与 R45-2 一起改（先改规格）**：检查 11 加一道结构核对：放行名单里程序的 allow，两种情形各要有一条 ask 或 deny 规则（新加的或已有的），它的 `tool` 覆盖 allow 的每个工具，`match` 去掉那个会话条件之后与 allow 的 `match` 相同；或者是只点名程序（列表包含 allow 的程序）、只带那个会话条件的规则（默认策略的两条就是这样）。找不到就拒绝。原有的再判留着。通过了这道核对的配套规则，在 `shadowed`、`conflict` 里不再算，改成一行注明"配套规则在不可信情形下改为问"。
2. **O-1（要先定设计）**：至少两处要改，都要使用者定：
   - 检查：放行的程序在归一化层里有会运行命令的子命令或选项时，要么拒绝没有限定子命令的 allow，要么把它当名单里的程序（警告加检查 11）；再在金丝雀里加 `docker exec`、`podman exec`、`git difftool -x`、`git bisect run`、`brew bundle exec` 这一类。
   - 归一化层：`git bisect run`、`brew bundle exec` 标上 `exec`（它们后面跟的就是要运行的命令）。
3. **O-2**：块标量的 `expect` 只换掉值本身（或拒绝并说明是哪条测试），拒绝信息说清楚是"合并后的文本"。
4. **R45-3、R45-4、R45-5、R45-6、O-3**：改文字；R45-3 也可以把同一个时间传给 `writer.apply`；R45-5 照 `existing-tests-changed` 去重，"and N more" 数测试。
