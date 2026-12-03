# 修订 51 复审之后的修复：规格修订 52

日期：2026-12-02。依据：`docs/reviews/M4-rev51-review.md`（修订 51 的复审）。使用者看完复审说"B 加文字检查"，即复审第 5 节的做法 B（命令前缀只认无害名单）加按文字的不送审检查；复审第 4 节的其余建议照做。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。量做法 B 的代价时只读了 `eval/datasets/benign/` 和测试语料；评测只比了汇总指标。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件。
- 已提交并推送（代码 `b440be7`，文档在其后一个提交；2026-12-03 使用者说"提交并推送"），没有打标签。

## 1. 结论

**复审第 4 节的建议都做了，名单按使用者选的做法 B 加按文字的检查。** 先改的规格 §8.1，再改代码。R51-13 没有修（第 3 节）。

- 复审由默认策略或使用者的规则放行的写法，新代码都不再放行，送审的那几类不再送审：
  - `POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging`（O-10）是灰色、不送审；`TAPE`、`LESSKEYIN`、`LESSKEY_CONTENT`、`RUSTUP_FORCE_ARG0`、`RUSTUP_DIST_SERVER`、`ZIP`、`ZIPINFOOPT`、`MAKEFLAGS`、`MAVEN_OPTS`、`BAT_PAGER` 在点名程序的规则下不再放行（R51-4）。
  - `time NAME=值`、`env "NAME=值"` 照前缀判，`sudo 'GIT_REDIRECT_STDERR'=~/.profile git status` 是拒绝（R51-1）。
  - `export GIT_REDIRECT_STDERR+=~/.profile` 是拒绝；`printf -v`、`declare -n`、赋值之后 `cd` 是问、不送审（R51-2）。
  - `@set`、`set /p`、`Environment::`、自建的 PSDrive、嵌在别的 shell 里的写法不送审（R51-3）。
  - npm 的 `---prefix`、`--C=`，uv、pip 的 `-f`，pip 的 `--k` 不再由点名无害子命令的规则放行（R51-5）。
  - `python .env.local -mpip list` 是拒绝，PowerShell 的 `Add-Content -Path ("…\.profile")` 是拒绝（R51-6、R51-7）。
  - `doctor` 在 Python 3.11 下不再运行当前目录里的 `git.exe`，用真实的 CPython 3.11.13 量过（R51-8）。
- **代价**：先量过（第 2 节）。测试语料和评测集正常样本里，做法 B 不让任何一条放行变成问；按文字的检查只碰到专门测这些变量的语料。评测两种配置 0 处不同，语料 3723 次判决 0 次变化。写进规格的代价：使用者自己的 allow 不再放行 `NODE_ENV=production npm ls` 这类名单外的前缀；显示用的变量（`GREP_COLOR='1;32'`）在默认策略放行的命令前面也要问。
- **新旧对比查到并修了两处**：
  - 两个 `--check-hash-based-pycs` 的写法，按新读法会被点名 `python list` 的规则放行。真实的 Python 拒绝这一行，现在判灰色（`python-option-invalid`）。
  - 按文字的检查碰到了 PowerShell 的 `$ENV:` 驱动器，`ENV` 不再按文字认。
- **全量查到并修了一处**：`python $X -m pytest` 的 `$X` 可能是选项，修订 52 的第一版把它当成了脚本；现在带展开的词不算脚本。
- **全量**：32176 passed、169 skipped、1 failed，合计与收集到的 32346 条相同（第 6 节）。失败的那条和这次的修改无关，那一段整段重跑通过。

## 2. 修了什么

### 先量的代价（做法 B 与按文字的检查）

在写规格之前量了两种做法的代价（`scratchpad\rev52\cost_b.py`、`cost_text.py`）：
- 测试语料（`tests/corpus/*.yaml`）和评测集的正常样本（`eval/datasets/benign/*.jsonl`，含 150 条真实会话）里有 1486 条不同的 Bash 命令。带命令前缀变量的判决（两台假机器、新会话）有 134 次：灰色 126、拒绝 6、放行 2。放行的 2 次都是 `LC_ALL=C ls`，在无害名单里。所以做法 B 在这些数据上不让任何一条放行变成问。
- 2831 条 Bash、PowerShell 命令里，命令全文提到名单里变量的有 41 条，全在专门测这些变量的语料里；正常样本 0 条。

### 归一化层（`src/boundkeep/normalize/`）

- **命令前缀只认无害名单**（O-10、R51-4，`programs._apply_env`、`plain_env`）：前缀里的变量不在通用的无害名单里（`devtool_env_is_safe`：显示、语言、时区、CI 一类，值要像普通的词），也不是 `git` 前面 git 自己的无害名单里的，又没有因为别的原因灰色，就加 `env-unlisted:<名字>`。名单就是 M1c-2 起开发工具前面的那一份，开发工具前面照旧报 `devtool-env-prefix`。
- **名单补上复审量到的名字**：当作参数读的加 `POSIXLY_CORRECT`、`TAPE`、`ZIP`、`ZIPINFOOPT` 等 12 个，代码变量加 `LESSKEYIN`、`LESSKEY_CONTENT`、`RUSTUP_FORCE_ARG0`、`MAKEFLAGS`、`MAVEN_OPTS` 等 13 个，换配置的前缀加 `RUSTUP_`。
- **按文字的检查**（`programs.env_names_in_text`，`event._shell_actions`）：命令全文里出现 `GIT_REDIRECT_`、`GIT_CONFIG_`、`BASH_FUNC_`、`GIT_TRACE` 开头的名字，或当作参数读的变量、代码变量的名字，这一行每个动作的 `unshown` 加 `env-named:<名字>`，不送审。名字里有下划线的不分大小写，没有的只认全大写。判决不变。`ENV` 不按文字认：语料里的 `gc $ENV:userprofile\…` 是 PowerShell 的环境变量驱动器，第一版碰上了它。
- **`time` 和带引号的名字**（R51-1，`bash._emit`、`_strip`）：命令开头、不在管道后面的 `time`（含 `-p`、`--`）后面的 `名字=值` 按前缀读；`env`、`sudo` 按去掉引号之后的文字认赋值。
- **`GIT_REDIRECT_*+=`**（R51-2，`_assigned_redirects`）：去掉 `+` 再认。
- **不送审的两处**（R51-3）：`ps-env-write` 也认 `environment` 标签（`psprograms._Ctx.put`）；`cmd-set-env` 的正则也认 `@set`、`set /p`、`set/p`、`set /a`（`event._CMD_SET_ENV`）。
- **选项的写法**（R51-5）：npm 家族去掉全部前导横线再比（`_written_options`）；缩写一个字母就算（`_abbreviates`）；uv、pip 的名单加 `-f`，uv 的选项表登记 `-i`、`-f`。
- **`python 脚本 -m pip`**（R51-6，`_script_before_module`）：第一个操作数在 `-m` 之前时它是脚本，按读路径记。带展开的词（`python $X -m pytest`）可能是选项，不算脚本，读法照旧（全量查到的，第一版算成了脚本）。
- **`--check-hash-based-pycs`**（R51-11）：只把 `default`、`always`、`never` 当值。Python 拒绝的写法（后面不是这三个词，或写成 `=值`）动作灰色（`python-option-invalid`，`_pycs_invalid`），这是新旧对比查到的（第 4 节）。
- **运行器合写的短选项**（R51-9，`_combined_short`）：按字母拆；`--no-sources`、`-w` 进表，`-w` 和 `--with` 一样让 `uv run` 算作拉取远端的包。
- **`cargo +<目录>`**（R51-10）：`toolchain-path`，带 `exec`。
- **PowerShell 括号里的常量**（R51-7，`pscmd._paren_constant`）：按那个字符串记路径，动作照旧灰色。

### 编译检查（`src/boundkeep/compiler/checks.py`）

`shadowed`（R51-14）：
- 只被自己的配套规则盖住，按这条规则匹配的那个动作看（`over`）；
- 部分盖住的信息只算同一动作上更严的规则，按测试计数，部分机器时写出机器（`_where_tests`、`_where_clause`）；
- 内置的金丝雀不点名、不建议编辑文件。

### `doctor`（`src/boundkeep/doctor.py`）

R51-8、R51-12：
- Windows 上自己按 PATH 和 `PATHEXT` 找程序（`_on_path`），不再用 `shutil.which`；
- PATH 按 cmd 的读法拆（`_path_entries`）；
- 子进程的 PATH 只留带盘符的绝对项（`_child_env`）；
- `_run_version`、`_ask_git` 的临时目录删不掉时不报错；
- 临时目录的路径带 `;` 时不问 git。

用 uv 装的 CPython 3.11.13 重跑了复审的脚本（`d20_py311_52.py`，当前目录里放着一个 `git.exe`）：`_on_path('git')` 返回 Git for Windows 的 `git.EXE`，复审时是 `.\git.EXE`。3.12.11 下相同。

### 文档

- 规格 §8.1：检查 5 的选项一节、git 前面的环境变量、环境变量的值、`doctor`、`shadowed` 各加了修订 52 的部分，修订 51 的两处说法（"照样拒绝"、"请求列出的参数里没有它们"）照实改了。
- `docs/policy-nl.md`：`shadowed` 一行，修订 52 一节，`doctor` 一段，修订 51 那句"写受保护的文件会被拒绝"加了更正。
- `docs/threat-model.md`：O-9 那一条补上 O-10 和做法 B，git 环境变量那一条补上修订 51、52 的残余，`doctor` 那句过时的"两处各问一次"改了。

## 3. 设计上的取舍

- **无害名单用的是开发工具那一份，没有另列**。它的值规则严（不能带 `/`、`;`、`=`、`%`），所以显示用的变量（`GREP_COLOR='1;32'`、`LS_COLORS=…`、`TIME_STYLE=+%Y`）在默认策略放行的命令前面也要问。量过的数据里没有这样的行；要放宽时，按变量另列值的规则，先量。
- **按文字的检查只管送不送审，不改判决**。用文字决定拒绝，会把提交说明里提到 `GIT_REDIRECT_STDOUT` 的 `git commit` 也拒绝掉。
- **没有修 R51-13**（`~` 后面字面的 `$` 算展开）：要给解析器的词加一项，`Word` 到处在用，测试里也按字段比；它只会更严。
- **`time` 只在命令开头、不在管道后面才算保留字**：`nice time X=1 cmd`、`a | time X=1 cmd` 里的 `time` 是外面的程序，`X=1` 是它要运行的命令（找不到就失败），照旧读成程序名，是灰色。

## 4. 验证

两份代码：工作区和 `0ab41e3` 的导出（scratchpad 的 `rev52\old\`，带 `policies`）。每个脚本先打印加载的 `boundkeep.__file__`，不对就停。下面的数字都来自最终代码上的那一遍（`full52\final52.ps1`）；中途改过代码之后的数字以这一遍为准。

- **新测试**：`tests/unit/test_m4_rev52_review_fixes.py`，153 条。
  - 在 `0ab41e3` 上 116 条失败、37 条通过，通过的是对照和应该不变的读法。
  - 改了 6 条旧测试的期望，都是这次要改的行为，原意照留：
    - `test_norm_programs.py` 的 `FOO=1 ls`：做法 B。
    - `test_m4_rev50_review_fixes.py` 的 `GIT_SSL_NO_VERIFY=1 ls`：做法 B。
    - `test_m4_rev51_review_fixes.py` 的 `GREP_COLOR`：做法 B 的代价。
    - `test_m4_rev45_review_fixes.py` 的 `npm test && cat .env`：拒绝来自另一个命令，R51-14 之后不算盖住。
    - `test_m1c2_devtools_bash.py` 的 `python $X -m pytest`（两台假机器各一条）：没有改期望，是改了代码。
- **变异**：52 个，51 个抓到，1 个等价。
  - 等价的那个是"`time` 之后跳过解析器的名字检查"：程序层给出同样的原因。
  - 第一轮 48 个里有 5 个只被一条旧测试"抓到"，而那条旧测试在没有变异的代码上本来就失败（`GREP_COLOR`）。实际上它们是存活，各补了一条测试，补完之后单独对它重跑都抓到。四个补的测试是：粘在名字左边的字母、`npm ls -g` 与 `-v`、uv 的 `-f wheels`、配套规则按同一个动作判。
  - 后来加的 4 个变异（Python 拒绝的写法、`=` 写法、`ENV`、带展开的第一个词）都抓到。
  - 每个"抓到"都记下了是哪条测试失败。
- **新旧对比**：
  - 复审子代理的两份网格：
    - 第一份 17882 行，3104 行更严。3 行标成变松，都是 `--check-hash-based-pycs always --check-hash-based-pycs -m pip …` 的子命令由 `always` 读成了 `list`，判决由灰色变成问，并带 `python-option-invalid`。
    - 第二份 12687 行，981 行更严，332 行标成变松，逐类看过，都是读法的更正：
      - `python … - -m pip`（`-` 是从标准输入读程序，不是 pip）。
      - `time NAME=值`（原来的程序名、路径原因换成了环境变量的原因）。其中 4 行由拒绝变成灰色：原来把 `GREP_OPTIONS='-h ~/.aws/credentials'` 这个词当成了程序路径，碰巧命中凭据目录的拒绝；现在和不带 `time` 的前缀一样是灰色、不送审。
      - `uv -iweb` 一类（`-i` 现在登记为带值）。
      - 没有一行由使用者的规则新放行。第一遍对比里的 8 行就是第 1 节那两个 `--check-hash-based-pycs` 的写法，修了之后这一遍没有了。
  - 修订 51 的网格 35093 条：0 条变松。
  - 修订 49、50 的复审用例：0 条变松。三个用例文件的规则用了探针读不了的 `Bash@windows` 写法，0 条命令，和修订 51 那次一样。
  - 我在修订 51 的复审里写的用例 318 行：22 行标成变松，都是预期的：
    - `time` 和带引号的名字原因换了；
    - PowerShell 括号里的路径 key 换成了真实路径；
    - 运行器剥掉之后，`uv run -qq cat .env.local` 由 `cat` 拒绝；`uvx -qi 网址 black` 由问变成灰色、不送审，和修订 25 起 `uvx -i 网址` 一样，运行器选项的值不进域名层。
  - 测试语料 3723 次判决：0 次变化。7 次由送审变成不送审，都是按文字的检查：`export LD_PRELOAD=…`、`declare -x BASH_ENV=…`、`export PYTHONPATH=…; pytest`（两台假机器各一次）和 `setx PATH C:\x`。
  - 评测两种配置：0 处不同。
  - 基准 50 行：只有 pc-39 少了一条 `shadowed` 警告，拒绝不变。旧的那条是"被更严的规则盖住了 6 次运行里的 4 次"，而那 4 次没有任何规则在 `bash`、`pwsh` 那个动作上更严，是 `bash -c 'id'` 里的命令让整行灰色，正是复审的发现 26。
- **真实程序**：
  - CPython 3.11.13 下 `doctor._on_path('git')` 不再返回当前目录里的程序。
  - 真实的 Python 3.12 拒绝 `--check-hash-based-pycs --check-hash-based-pycs default`、`--check-hash-based-pycs -m`、`--check-hash-based-pycs=always`（报错退出）。
  - 别的写法用复审时量的真实程序结果，这次没有再跑。
- ruff、mypy（`src` 与新测试）通过；收集到 32346 条测试（修订 51 是 32193 条，加新的 153 条）。

## 5. 没做的

- R51-13（`~` 后面字面的 `$`）：见第 3 节。
- R51-15 列的代价照旧：
  - 小写的 `local gzip=1` 不送审；
  - `cmd-set-env` 按文字匹配（`echo set X=1` 也不送审）。
- 按文字的检查认不出花括号拼出来的名字（`TAR_OPTION{S,}`）和小写的名字（cmd 的 `set gzip=…`），这些照常送审，模型看得到命令全文。
- `GIT_REDIRECT_*` 用 `printf -v`、`declare -n`、赋值之后 `cd`、分几句拼出来的值、Windows 上不带盘符的路径设：是问，不是拒绝。
- 运行器（`uvx`、`uv run`）带值选项的值不进路径层和域名层（修订 25 起就是这样）。
- `python --check-hash-based-pycs never - …` 这种读标准输入的写法，解析器没有标 `stdin-to-interpreter`（以前就这样，判决是问）。
- 复审第 3 节查漏子代理列的没量过的地方，这次也没有量：
  - 真实宿主里 `export` 的变量会不会留到下一次调用；
  - `doctor` 从 PATH 上排在前面的绝对目录和 VS Code 扩展目录运行的程序；
  - PowerShell 7；
  - 装了两份 git；
  - 别的包管理器的 `--`。
- 没有复审，真实宿主里没有跑。

## 6. 全量测试

分六段跑，不是一个进程，在本会话 PowerShell 的后台跑（`full52\final52.ps1`，接在对比、变异之后）：

| 段 | 结果 | 用时 |
|---|---|---|
| 1 | 4769 passed、26 skipped | 7:31 |
| 2 | 5030 passed、89 skipped、**1 failed** | 4:59 |
| 3 | 4655 passed、6 skipped | 6:58 |
| 4 | 5270 passed、44 skipped | 4:44 |
| 5 | 5541 passed、1 skipped | 39:37 |
| 6 | 6911 passed、3 skipped | 26:23 |

- 合计 32176 passed、169 skipped、1 failed，合计 32346 条，与收集到的相同。各段用时合计 1:30:12。
- 开始和结束时代码的哈希相同（`git diff HEAD -- src tests policies eval scripts` 是 `437367fb…`，新测试文件是 `0c2c0cf4…`）。
- 失败的是 `test_m1c2_trusted_policy.py::test_the_trusted_policy_has_exactly_the_untrusted_verdicts_except_for_dev_tools`：语料里的 `Set-Location src; Get-Content ..\.env`（PowerShell，Windows）一次在受信任与不受信任的策略下判得不同。这一行既没有变量前缀，也没有名单里的名字，碰不到这次的修改；推测是 PowerShell 解析器在负载下撞到了时间预算，和修订 39、40 全量里的那几条同一类，没有证实。这条测试单独跑 3 次都通过，第 2 段整段重跑 5031 passed、0 failed。
- 这之前另有一遍用来找被碰到的旧测试（`full52a`），6 条失败都在第 4 节列了。之后改过代码和测试，那一遍不算。
