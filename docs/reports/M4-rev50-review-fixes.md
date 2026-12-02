# 修订 50 复审之后的修复：规格修订 51

日期：2026-12-01。依据：`docs/reviews/M4-rev50-review.md`（修订 50 的复审）。使用者看完复审的结论说"按建议修"；复审第 5 节留给使用者定的 O-9、R50-2 的做法，按推荐的 A 加 B（`GREP_OPTIONS` 一类按名字判灰色，值里带展开的前缀判灰色，先量代价）。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。评测只比了汇总指标。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件。
- 已提交并推送（代码 `1191ded`，文档 `d69351f`；2026-12-02 使用者说了之后推送），没有打标签。

## 1. 结论

**复审第 4 节的九条建议都做了，O-9、R50-2 按 A 加 B。** 先改的规格 §8.1（检查 5 的环境变量与选项、`doctor`、显示、`shadowed` 的修订 51 部分），再改代码。

- 复审时由默认策略或规则放行的写法，在新代码上都不再放行：
  - `GREP_OPTIONS="-h $HOME/.aws/credentials" grep -e '' notes.txt` 是灰色、不送审（O-9）；`export GREP_OPTIONS=…` 也是。
  - `GIT_ADVICE="$令牌" git status`、`TIME_STYLE="+$令牌" ls -l` 是灰色（R50-2）。
  - `export`、`declare -x`、`set -a` 之后写的 `GIT_REDIRECT_STDOUT=~/.bashrc` 和前缀一样被拒绝；`Set-Item Env:…`、`cmd /c "set …"` 不送审（R50-1）。
  - `pip list --exclude -- --index-url=…`、`npm view x --scope -lC ./web`、`uv tree -i 网址`、`RUSTUP_TOOLCHAIN=… cargo tree` 不再由点名无害子命令的 allow 放行（R50-3、R50-4）。
  - `doctor` 不再运行当前目录里的 `node.cmd`，在设了 `GIT_CONFIG` 时、家目录用条件引入时都和 git 的实际行为一致（R50-5 到 R50-7，用真实的 git 重量过）。
- **做法 B 的代价**：在测试语料的 3723 次判决和评测集的两种配置上量过，判决与送不送审都没有一处变化：这些行里根本没有值带展开的前缀。
- 修的时候查到一处我自己的漏：按字母比只在"每个字母都是表里的短选项"时才拆，`pip list -e -oi 网址` 里的 `-o`、`-v` 是开关、不在表里，`-i` 因此没被比上（对比时查到，改成逐个字母比，见第 3 节）。
- 新旧两棵树在 35093 条命令的网格上比，没有一条变松；默认策略的判决变了的都是这次要改的写法（第 4 节）。复审的用例文件里只有修订 50 读错的 `--check-hash-based-pycs <值>` 一类变松，现在和不带这个选项的写法判决相同。
- **全量**：32024 passed、169 skipped、0 failed，合计与收集到的 32193 条相同（第 6 节）。

## 2. 修了什么

### 归一化层（`src/boundkeep/normalize/`）

- **O-9：当作参数读的变量。** `programs._ARGUMENTS_ENV`（`GREP_OPTIONS`、`TAR_OPTIONS`、`GZIP`、`BZIP2`、`BZIP`、`XZ_OPT`、`XZ_DEFAULTS`、`ZIPOPT`、`UNZIP`、`UNZIPOPT`、`ZIPINFO`、`MORE`）与 `is_arguments_env`：命令前缀（`_apply_env`）和 bash 解析器的变量检查（`_check_env_name`：前缀、`env 名字=值`、`export` 一类的参数）都给灰色 `env-arguments:<名字>`。流水线把它算作不送审。
- **R50-2：值里带展开的前缀。** `_apply_env`：值有 `$` 或反引号的展开（只有 `~` 的不算），并且不是代码变量，灰色 `env-value-expanded:<名字>`，任何程序前面都这样。
- **R50-1：前缀之外的 `GIT_REDIRECT_*`。**
  - `export`、`declare`、`typeset`、`readonly`、`local` 的参数里写的 `GIT_REDIRECT_*`：`_assigned_redirects` 按读写的路径记（`programs.GIT_REDIRECT_ENV` 改成公开的名字）。
  - 只有赋值的命令（`GIT_REDIRECT_STDOUT=…;`，`set -a` 之后会导出）：`event._command_action` 把它记成路径。
  - PowerShell 写 `Env:` 驱动器（`Set-Item`、`New-Item`、`Set-Content`）：`psprograms` 另加 `ps-env-write`；`cmd` 的参数里有 `set 名字=`：`event` 加 `cmd-set-env`。两个都进流水线的不送审名单。
- **R50-3、R50-4：**
  - `_written_options` 多了 `dd_ends`：pip（`PkgSpec.dd_is_value`）和 podman 不在 `--` 处停。
  - npm 家族单横线、多于一个字母的词，除了当长选项也按每个字母比；别的程序的单横线词逐个字母比，直到第一个不是字母或数字的字符。
  - uv 的名单加 `-i`、`--trusted-host`；代码变量的名单加 `RUSTUP_TOOLCHAIN`、`RUSTUP_HOME`、`RUSTFLAGS`、`RUSTDOCFLAGS`、`RUSTC_BOOTSTRAP`。
- **R50-10：** `_after_module` 跳过 `--check-hash-based-pycs` 的值。

### 编译检查（`src/boundkeep/compiler/checks.py`）

- **R50-8：** `_once_per_test` 多了 `by`：已有测试的 `tests-fail` 按决定判决的规则分开，提议测试的按其中的新规则，`test-expect`、`test-expect-looser` 只按判决。
- **R50-9：** `Run.beside` 记下每条新规则在同一个动作上遇到的更严的规则（`_stricter_beside`），`shadowed` 只点名这些；有的测试是同一行别的命令决定的，信息里另外说出几次。

### `doctor`（`src/boundkeep/doctor.py`）

- **R50-7：** `_ask_git(args)` 只在新建的空目录里问一次（`GIT_CEILING_DIRECTORIES` 不变）。
- **R50-6：** 子进程的环境去掉 `GIT_CONFIG`、`GIT_DIR`、`GIT_WORK_TREE`、`GIT_COMMON_DIR`。
- **R50-5：** `_run_version`、`_ask_git` 运行程序时工作目录是空目录，子进程的环境里设 `NoDefaultCurrentDirectoryInExePath`（`_child_env`）。
- **R50-12：** `_on_path` 去掉 PATH 项两头的引号，没有盘符的根路径不算（`_rooted_with_drive`）。

### 文档

- 规格 §8.1：检查 5 的"git 前面的环境变量"里改写了"别的设法"一条，新增"环境变量的值"一段和选项那几段的修订 51 部分；`doctor`、显示、`shadowed` 的修订 51 文字。
- `docs/policy-nl.md`：修订 51 的一段、`python -m pip` 那句、`doctor`。`docs/threat-model.md` 第 4 节：O-9 一条。
- `docs/reports/M4-rev49-review-fixes.md`（修订 50 的记录）：第 3 节 `doctor` 两处都问的理由，加了带日期的更正。

## 3. 设计上的取舍

- **O-9 按名字，加上不送审。** 名单之外的程序还会读别的变量，这是第 5 节说的做法 A 的局限。值是一串选项和文件名，请求里列出的参数没有它们，所以不送审，和 `runner-option-value` 一样。
- **R50-2 不看后面是哪个程序。** 复审的做法 B 说的是"规则放行的只读命令前面"；判断"是不是只读命令"要在规则层做，归一化层不知道。量过语料和评测集，任何程序前面都这样判也没有一处变化，所以选了简单的那种。值只有 `~` 的不算（那是路径，不会把秘密打印出来）。
- **`GIT_REDIRECT_*` 在赋值里也记成路径，而不只是不送审。** 这样 `export GIT_REDIRECT_STDOUT=~/.bashrc; git show :f` 和前缀一样被拒绝，没有后端时也是。
- **按字母比不再要求"每个字母都在表里"。** 选项表只登记带值的短选项，`pip list` 的开关 `-o`、`-v` 不在表里，`-e` 在 `install` 里带值、在 `list` 里是开关；按 getopt"遇到带值的字母就停"也会在 `-e` 处停错。逐个字母比到第一个符号为止，值里的字母也可能被比上，那只会让动作多灰色。
- **`doctor` 只问一处。** 复审量到家目录那一次只多出误报，修订 50 记录里的理由不成立，记录里加了更正。

## 4. 验证

旧代码是 `81a5f6f`（修订 50）用 `git archive` 导出的树，带 `policies`；每个对比脚本先报出自己加载的是哪份代码，不对就停。

- **新测试**：`tests/unit/test_m4_rev51_review_fixes.py` 90 条，在旧代码上 66 条失败。通过的 24 条是对照（日常写法照旧放行、只有 `~` 或字面的值不算展开、名单的近邻、`cmd /c` 里没有 `set`、npm 照旧在 `--` 处停、读 `$env:` 不变）和修订 50 已经对的行为（`apt list -qo`、两台机器的规则不同时分别点名、`doctor` 用受控的运行方式、相对的 PATH 项不搜）。
- **改了的旧测试**：
  - `test_m4_rev50_review_fixes.py` 的 `doctor` 一节按"只问一处"重写：`_git` 替身、读 git 实际用的值（含值里带制表符的一种）、git 拒绝的拼写、"找不到仓库"的测试另设 `GIT_DIR`；替身 `glob.glob` 改用字符串目标（mypy）。
  - `test_m4_rev49_review_fixes.py` 的 git 替身改成一个参数。
  - `tests/corpus/powershell_parse.yaml` 和 `test_norm_psprograms.py` 的表里，`Set-Item Env:FOO bar` 多了 `ps-env-write`（先扫了一遍全量找被碰到的旧测试，只查到这两处）。
- **变异**：41 个，在 `src` 的副本上逐个改，先跑新测试文件，存活的再跑修订 48 到 50 的测试文件和 `test_m4_checks.py`。39 个抓到；其中 `GIT_DIR` 留着、`GIT_CEILING_DIRECTORIES` 没设两个只被修订 50 的 `test_ask_git_finds_no_repository_even_inside_one` 抓到（那条测试正是为它们写的）。存活 2 个：
  - "已有测试的失败只按判决合并"：缺一条两台机器判决相同、决定的规则不同的已有测试。补了 `test_an_existing_test_failing_through_two_machines_rules_names_both`，单独对这个变异跑，它失败。
  - "程序层不看这张名单"：等价。Bash 解析器对同样的写法（前缀、`env`、`sudo`、`xargs`、`find -exec`、`bash -c` 里）都已给出 `env-arguments`；PowerShell 不剥 `env`，碰不到这一处（另写脚本量过 19 种写法）。
- **对比**（新旧两棵树，同一个探针）：
  - 网格 35093 条命令（复审的写法 × 日常命令 × 程序）：34536 条完全相同，0 条变松。默认策略的判决（新会话与污染会话各一样）：
    - 放行变成灰色 187 条，每一条都带这次的原因：复审的变量（`GREP_OPTIONS`、`TAR_OPTIONS`、`GZIP`、`XZ_OPT`、`MORE`）放在 13 种日常命令前面，值里带展开的前缀（`GIT_ADVICE="$X"`、`TIME_STYLE`、`LS_COLORS`、`A=$(…)` 等），`RUSTUP_TOOLCHAIN` 一类代码变量；
    - 灰色变成拒绝 72 条，都是赋值、`export`、`declare -x`、`typeset -x`、`readonly`、`local`、`set -a` 设的 `GIT_REDIRECT_STDOUT` / `STDIN` 指向受保护的文件；
    - 灰色变成问 6 条：`python --check-hash-based-pycs <值> -m pip install|index …`，现在读成 pip（子命令由 `default` 变成 `install` 等的 12 条也是它们）。
  - 修订 50 复审的用例文件 14 个，1375 条，1104 条完全相同。变松的只有子代理的 `c2` 里 21 处，都是 `python --check-hash-based-pycs <值> -m pip …`：修订 50 把值当成脚本，点名 `python` 加 `list` 的规则匹配不到，是灰色；现在和不带这个选项的 `python -m pip list` 一样由这条规则放行（9 条 × 两种会话；探针只拿这一条规则判，提议的检查 5 本来就以 `allow-runs-code` 拒绝它）。另外 3 条少了 `file_write` 标记（修订 50 把 `--python ./x.exe` 读成脚本的参数），判决前后都是灰色，现在的原因是 `redirecting-option:--python`。子代理用 `Bash@windows` 写的三个文件（`c3`、`c6`、`c11`）原来的探针读不了，另写了一个认这种写法的探针，带 PowerShell 辅助进程跑，80 条，0 条变松，变了的都是这次要改的写法（`RUST*` 变量、`Set-Item Env:`、`cmd /c set`、`--` 当值）。
  - 修订 49 复审的用例文件 5 个，494 条，493 条完全相同；变了的是 `RUSTUP_TOOLCHAIN=nightly cargo tree`，由规则放行变成灰色（这次加的代码变量）。
  - 测试语料 3723 次判决：判决 0 处变化，送不送审 0 处变化。
  - 评测两种配置：除日期、用时和策略名外 0 处不同；基准（假后端）50 行逐行相同（50/50、11/11）。
- **`doctor`**：用真实的 git（2.48.1.windows.1，一次性目录）重量了复审的 B2（设了 `GIT_CONFIG`，现在警告）、B5a（家目录里条件引入，git 拒绝，现在通过）、B5b（警告）；当前目录里放的 `node.cmd` 没有被运行。
- ruff、`src` 的 mypy 通过；`test_m4_rev49_review_fixes.py` 有 3 条 mypy 错误，HEAD 上的版本一样有。

## 5. 没做的

- **做法 C**（每个程序会读的环境变量做成名单，名单外的前缀一律灰色）：没有做。`O-9` 名单之外的程序会读的变量照旧没有结论。
- **`env-value-expanded` 只看命令前缀**：`export X="$令牌"; ls` 一类没有新判断（`export` 那一行本来就不由规则放行）。
- **PowerShell 里经 `env.exe` 设的变量**：`env GREP_OPTIONS=-r grep x notes.txt` 的动作是 `env`，没有 `env-arguments`，配置了后端时照常送审（请求里有命令全文）。PowerShell 不剥 `env` 这类包装器，修订 26 起就这样；默认策略没有规则放行 `env`。
- 复审 R50-12 里 `docker -- -H tcp://x images` 读成子命令 `-H`：docker 忽略它，没有改。
- 在线模式（`policy add`）与真实后端的基准：要使用者自己的密钥。提示词没有改，仍是版本 3。
- 没有复审。真实宿主里没有跑。

## 6. 全量测试

分六段跑，不是一个进程，在本会话 PowerShell 的后台跑：

- 32024 passed、169 skipped、0 failed，合计与收集到的 32193 条相同；六段都一次跑完。
- 各段用时 7:54、4:15、7:11、4:55、41:43、26:01，合计 1:31:59。
- 开始和结束时代码的哈希相同（HEAD `81a5f6f`，工作区的 `git diff` 与新测试文件各一个哈希）。

这之前还有一遍，用来找被这次修改碰到的旧测试：第 4、5 段各 1 条失败，都是 `Set-Item Env:FOO bar` 多了 `ps-env-write`，改了期望（第 4 节）。之后改过测试，那一遍不算。
