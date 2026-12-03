# 修订 52 复审之后的修复：规格修订 53

日期：2026-12-03。依据：`docs/reviews/M4-rev52-review.md`（修订 52 的复审）。使用者看完复审说"按建议修"，即复审第 4 节的八条建议。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。评测只比了汇总指标。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件。会删掉自己目录的脚本都先检查那个目录的名字。
- 已提交并推送（代码 `a4ac6b1`，文档 `84aa7e2`；使用者说"分两次提交"，之后说"推送"），没有打标签。

中途到过一次用量上限，停在代码改到一半的地方；使用者说"继续修订 53"之后从那里接着做。

## 1. 结论

**复审第 4 节的八条建议都做了。** 先改的规格 §8.1，再改代码。

- 修订 52 带来的两处回退回到了拒绝：
  - `Remove-Item -Recurse -Force ('q’ -replace ‘q’, ‘D:\')`（R52-1）。
  - `uv run -qs .env.production`、`uv run -qq .env.production`、`uv run --no-sources .env.production`（R52-2）。`uv run .env.production`、`pipx run .env.production`（早就是灰色）也成了拒绝。
- 修订 52 带来的三处轻的也修了：约 30 万字符的一行保持拒绝（R52-8）；Python 拒绝的那一行不再被点名 `python list` 的规则放行（R52-9）；`doctor` 运行的是它找到的那个 `.cmd`（R52-11，`,`、`=`、`(`、`&` 和 `%名字%` 一起修了）。
- 早就有、修订 52 没堵全的几类：
  - 用 shell 选项打开的 POSIX 模式加 allexport：灰色、不送审（R52-3）。
  - `time time 名字=值`、`time K=* 名字=值`、管道右边的 `{ time 名字=值 …; }`、`env A-B=1 …`、`env --ignore-signal …`：后面的命令照常判，`env A.B=1 boundkeep mode audit-only`、`time time FOO=1 rm -rf ~/Documents` 是拒绝（R52-4）。
  - `python ~/.ssh/id_ed25519 -m pip list`、`python -X$PWD .env.production -m pip list`、`python --check-hash-based-pycs default -m boundkeep mode audit-only`、`uv -q run rm -rf ~/Documents`：拒绝（R52-5）。
  - 语言环境变量的值只认 `C`、`POSIX` 和 UTF-8：`LC_ALL=zh_CN.GBK cat 'é.txt'` 不再放行（R52-6）。
  - 紧贴选项的名字、用引号断开的名字、PowerShell 里拼出来的 `Env:` 路径：不送审（R52-7）。
  - `TZ=. TZ+=./x ls -l`、npm 的 `--no-script-shell 值`、`rustc +<目录>`、`GIT_NO_LAZY_FETCH`（R52-10、R52-12）。
- **代价**（写进了规格）：`LC_ALL=en_US ls`、`LANG=zh_CN.GBK git log` 要问；`uv run pytest` 多一个读路径 `<工作目录>/pytest`（这类行本来就不由规则放行）；`sh -c 'set -a; …'` 这样同时出现 `sh` 和 allexport 的行直接问；`GIT_NO_LAZY_FETCH=… git status` 要问。在测试语料和评测集上量到的变化见第 4 节。
- **新旧对比**：9.8 万行的网格没有一行由不送审变成送审；级别变松的行都属于四类有意改的读法（第 4 节）。测试语料 3723 次判决 0 次变化，评测两种配置 0 处不同，基准 50/50。
- **自查查到并修了一处**：PowerShell 里按文字认"算出来的 `Env:` 路径"的第一版，把 `"$env:TEMP\out.txt"` 这样的普通文件路径也算成了写环境变量。大网格里没有这种写法，是读自己的改动时看到的；现在前面紧挨 `$`、`{` 或字母数字的 `env:` 不算，补了对照测试和变异。
- **全量**：32458 passed、169 skipped、0 failed，合计与收集到的 32627 条相同（第 6 节）。第一遍有 22 条失败，都是 M1c-2 的旧测试拿 `LC_ALL=1` 当无害的值，改了期望之后那一段整段重跑通过。

## 2. 修了什么

### 先量的真实程序

写规格之前先量了四样（脚本和输出在 scratchpad 的 `rev53\mine\`）：

- **Git Bash 的语言环境**（`real_q.sh`）：`LC_ALL`、`LANG`、`LC_CTYPE` 各 25 种值，看 `cat 'é.txt'` 打开的是哪个文件。`C`、`POSIX`、带 `.UTF-8` / `.utf8` 的（不分大小写，后面带 `@euro` 也一样）读到的是原来的文件；`en_US`、`de_DE@euro`、`en_US.ISO-8859-1` 按 Latin-1 读，`zh_CN`、`zh_CN.GBK`、`zh_CN.GB2312`、`C.GBK` 按 GBK 读。`LANGUAGE`、`LC_MESSAGES`、`LC_COLLATE`、`LC_NUMERIC`、`LC_TIME`、`LC_MONETARY` 单独设成 `zh_CN.GBK` 不改文件名。
- **uv 0.7.11**（`real_uv.py`，离线、`--no-project`）：`uv run 名字` 把 `.py`、`.pyw`、任何名字的 zipapp、带 `__main__.py` 的目录当 Python 运行；没有扩展名的文件和 `.env.production` 启动不了（"program not found"）。`-s`、`-qs`、`--script`、`--gui-script` 运行任何名字的文件。`uv -q run`、`uv --offline -q run`、`uv --no-config --color never run` 都照常运行；`uv tool run -s`、`uvx -s` 报错。
- **cmd 的引号**（`cmdquote.py`）：四种把 `.cmd` 的路径交给 cmd 的写法，17 种目录名。Python 的参数列表在 `&`、`,`、`=`、`(`、`;`、`&&` 处被拆开；给路径加引号、或者自己启动 `cmd /d /s /c ""路径" …"`，`%OS%` 仍被展开，运行的是展开之后那个目录里的程序；只有把路径放进子进程环境的一个变量、命令行里写 `"%变量%"` 的写法 17 种都运行了找到的那个文件。
- **bash 5.2.37 和 GNU env 8.32**（`real_r.sh`）：`time -p time -p 名字=值`、`echo | if time 名字=值 …`、`echo | while time 名字=值 …`、`time K=* 名字=值` 都设了变量；`true | time 名字=值 …` 报 `time: command not found`；`env --ignore-signal 程序`、`env --block-signal 程序`、`env --default-signal 名字=值 程序` 都运行了程序；`env A-B=1`、`A.B=1`、`A+=1`、`-- -x=1`、带通配符的 `K=*`（有没有匹配的文件都一样）都是赋值；`wait -pNAME -n`、`wait -np NAME`、`read -aNAME`、`printf -vNAME`、`set -a` 之后的 `printf -v"NA"ME` 都写了那个变量。

### 归一化层（`src/boundkeep/normalize/`）

- **R52-1**（`pscmd._paren_constant`）：括号里的文字有 PowerShell 当引号读的七个弯引号之一时不当常量。
- **R52-2**：
  - `programs.peel_runner_options`：`uv run` 的 `-s`、`--script`、`--gui-script`（合写的也算）出现时，剥掉运行器之后在前面补一个 `python`，按 `python 文件 …` 判。合写的短选项里，带值的字母之后的字符是它的值，不再当字母读（`-qpsys` 的 `s` 不是 `-s`）。
  - `event._command_action`：最后剥掉的是 `uv run` 或 `pipx run`、程序词不带目录时，这个词也按读路径记。
- **R52-3**（`bash._note_modes`、`parse_bash`）：`set`、`shopt`、shell 的选项里打开 POSIX 模式和 allexport 的写法各记一个标记，一行里两个都有时灰色 `posix-mode-exported`；`pipeline._UNSHOWN_REASONS` 加上它。
- **R52-4**（`bash._emit`、`_strip`、`_parse_list`）：
  - `time` 连着出现时每个都按保留字剥；值里的通配符不让赋值的循环停。
  - 解析器新增 `pipe_rhs`（这条命令紧跟在自己那条管道的 `|` 后面）和 `kw_pending`（前一条命令只是 `if`、`while`、`then` 这些关键字）。`time` 是不是保留字原来看 `piped`，它在管道右边的花括号里一直是真。
  - `env`、`sudo` 的赋值按"命令之前带 `=` 的词"认（`_assign_cut`）；`env` 的三个信号选项改成不吃下一个词。
- **R52-5**（`programs._script_before_module`、`_peel_python_m`、`peel_runner_options`）：第一个操作数按第一个字符认；以 `-` 开头的词带展开时仍按选项读；`--check-hash-based-pycs 值` 之后的 `-m boundkeep` 照样剥；运行器子命令之前的选项也读。
- **R52-6**（`programs.devtool_env_is_safe`）：`LANG`、`LC_*` 的值只认 `C`、`POSIX` 和 `名字.UTF-8` / `.utf8`。
- **R52-7**：
  - `bash._emit` 对每条命令去掉引号之后的词（和赋值的值）再做一次按文字的检查。
  - `bash._semantics` 把 `printf -v`、`read`、`mapfile`、`getopts`、`wait -p`、`let`、`export` 一类写的变量名交给 `programs.env_named_variable`（不分大小写）；`_assign_targets` 新认 `wait -p` 和 `read -a名字`。
  - `psprograms._Ctx.put`：写的路径是算出来的值、文字里有 `env:` 或 `environment::` 时算 `ps-env-write`。
- **R52-8**（`programs.env_names_in_text`、`bash._unshown_name`）：每行最多记 8 个名字。
- **R52-9**（`programs._pycs_invalid`、`_after_module`）：`-W`、`-X`、`-Q` 的值跳过。
- **R52-10**：命令前缀的 `名字+=值` 后面有程序时灰色 `env-append:<名字>`；npm 家族 `--no-名字` 去掉 `no-` 再比一次；rustup 的其余代理（`rustc`、`rustdoc`、`rustfmt`、`cargo-fmt`、`cargo-clippy`、`clippy-driver`、`rust-analyzer`）的 `+<目录>`。
- **R52-12**：`GIT_NO_LAZY_FETCH` 移出 git 的无害名单。

### 编译检查（`src/boundkeep/compiler/checks.py`）

- `shadowed` 部分盖住的信息改成"matches N tests; a stricter rule overrules it on …"，机器写在最后（R52-12）。

### `doctor`（`src/boundkeep/doctor.py`）

- `_command_line`：Windows 上要运行的是 `.cmd`、`.bat` 时，自己启动 `%SystemRoot%\System32\cmd.exe /d /v:off /s /c ""%BOUNDKEEP_DOCTOR_EXE%" 参数"`，路径放在子进程的环境里；参数只许字母、数字和 `._-`。`_run_version` 和 `_run_git` 都用它（R52-11）。

### 文档

- 规格 §8.1 各处的"修订 53"、开头的"当前进度"。
- `docs/policy-nl.md`：修订 53 一段，`doctor` 的一句。
- `docs/threat-model.md`：第 4 节两处。
- `CLAUDE.md` 的状态说明。

## 3. 设计上的取舍

- **`uv run` 的程序词一律记读路径，不只在它"像文件"时记。** uv 按内容认 zipapp，名字什么样都可能被当 Python 运行，归一化层分不出来。代价是 `uv run pytest` 这样的行多一个路径；这类行带着运行器的标记，本来就不由任何 allow 规则放行。
- **POSIX 模式加 allexport 只做了"不送审加灰色"，没有改 GNU 工具的读法。** 复审给了两种做法；按"第一个操作数处停"重读参数要每个程序各改一遍。两样同时出现的行很少。
- **两个标记不看先后、不看是不是同一个 shell。** `set -o posix; set -a` 这个顺序实测并不导出变量，`sh -c 'set -a; …'` 也未必；但 `SHELLOPTS` 在 allexport 下会被导出并带给子 shell，哪些组合真的导出要逐个量。所以偏严。
- **语言环境变量按 `LANG` 和所有 `LC_*` 一条规则判**，没有只挑 `LC_ALL`、`LC_CTYPE`。实测只有这两个加 `LANG` 改文件名，但规则简单比少问几次要紧。
- **`env`、`sudo` 名字不合法的赋值记成那个名字的变量**，不另加灰色原因：它不在无害名单里，本来就灰色、不送审。`env A+=1` 的名字现在是 `A+`（env 实测就是设了这个名字的变量），不再按 `A` 去比名单。
- **PowerShell 工具里的 `bash -c '…'` 没有拆开判。** 这是早就有的缺口（`ps-nested-shell`，灰色、送审），修订 52 剥掉运行器之后露了出来。要把 Bash 解析器接到 PowerShell 的词上，牵涉面大，这次没有做，写进了规格。

## 4. 验证

脚本和输出都在 scratchpad 的 `rev53\`。旧树是 `d7f7a18` 的导出（`rev53\old\`，带 `policies`；`src` 和修订 52 的代码提交 `b440be7` 相同）；每个脚本都打印或检查加载的 `boundkeep.__file__`。

### 新测试

- `tests/unit/test_m4_rev53_review_fixes.py`：282 条。在旧树上 172 条失败、110 条通过；通过的是对照（不该变的写法）和旧代码已经对的行为。
- 改了旧测试的五处期望，都是这次要改的行为：
  - `test_m4_rev52_review_fixes.py` 里钉着 `shadowed` 旧文字的两条断言（R52-12）。
  - `test_m4_rev50_review_fixes.py` 的无害名单里去掉 `GIT_NO_LAZY_FETCH`。
  - `test_m1c2_review_fixes.py` 里把 `LC_ALL=1` 这类值当无害的两处（R52-6；全量才查到，见第 6 节）。

### 变异

- `rev53\mutants53.py`：84 个，改的是 `src` 的一份拷贝，仓库没有动。
- 第一遍：80 个被新测试文件抓到；1 个（`shadowed` 的文字）只被修订 52 的测试文件抓到，就是这次改了期望的那两条；3 个存活。
- 存活的三个各补了测试，补完之后单独重跑都被抓到：
  - 选项字母看不出来时放弃（原来的例子 `-u$X` 碰巧因为 `X` 是带值的选项而通过，换成了 `-u$V`）。
  - `set --posix` 不是 `set` 的选项（补了对照 `set --posix -a; ls`）。
  - `.bat` 和 `.cmd` 一样处理。
- 逐个看了抓到每个变异的测试名，都是测那一处的测试，没有被无关的测试碰巧抓到的。

### 新旧两棵树

没有一处由不送审变成送审。判决级别变松的行都属于下面四类，都是这次有意改的读法：

| 类 | 例子 | 旧 → 新 | 为什么 |
|---|---|---|---|
| 弯引号的错读收回 | `Get-Content ('q’ -replace ‘q’, ‘.env')` | 拒绝 → 灰色 | 修订 52 把整个表达式读成一个以 `.env` 结尾的路径，这个拒绝是错读带来的；现在和修订 51 一样是算出来的值 |
| 子命令之前的运行器选项 | `uv -q run pytest -q`、`pipx --quiet run black .` | 问 → 灰色 | 原来不剥运行器，命中的是对 `uv` 这个程序的询问规则；现在和 `uv run pytest -q` 一样判里面的命令 |
| `uv run -s` 按脚本判 | `uv run -qs rm -rf ~/Documents` | 拒绝 → 灰色 | uv 把 `rm` 这个文件当 Python 脚本运行，`-rf ~/Documents` 是它的参数（实测），不删除任何东西 |
| 赋值不再当程序 | `time time FOO=1 head -n 2 README.md -n .env.local`、`env A$(x)=1 head …` | 拒绝 → 灰色、不送审 | 原来把赋值当程序、每个参数都当路径读出来的拒绝；现在和修订 52 的 `time FOO=1 head …` 相同 |

各份对比：

- **复核子代理的大网格**（修订 52 复审的 `verify\grid.py`，拷到 `rev53\vgrid\`）：98170 行，三种会话。在最终代码上跑的那一遍（开始和结束时代码的哈希相同）：
  - 由不送审变成送审 0 行，出错 0 行，带辅助进程或预算原因的 0 行。
  - 新会话里级别变松 986 行：子命令之前的运行器选项 702，赋值不再当程序 190，弯引号 50，`uv run -s` 44。
  - 变严的：送审变成不送审 1785 行（`time time 名字=值` 一类现在按前缀判、PowerShell 里算出来的 `Env:` 路径），灰色或问变成拒绝 670 行，放行变成灰色 38 行（`TZ=. TZ+=./x …` 28，`GIT_NO_LAZY_FETCH=0 git …` 10）。
  - 这份网格在自查改掉 `$env:TEMP` 的误伤之前跑过一遍，两遍的数字相同（网格里没有那种写法）。
- **修订 51 复审的两份网格**（17882 行、12687 行）：变松 0 行；第一份变严 568 行，几乎都是 `名字+=值` 的前缀。
- **修订 51 的网格**（35093 条命令）：35084 条相同；不同的 9 条都是子命令之前的运行器选项（`uv -q run x`、`pipx --verbose run x`、`poetry -q run x`）。
- **修订 49 到 52 各次复审的用例文件**：
  - 修订 49、50 的（含三个写 `Bash@windows` 的文件，用认这种写法的探针另跑，没有再出现"0 条命令"）：变松 0 条。
  - 修订 51 的十个文件：变松 0 行。
  - 修订 52 的五个文件和这次的 `cases_a.py`（350 行，每条发现至少一行，带对照）：判决级别变松的只有上表的前两类，没有一行新送审。
- **测试语料**：3723 次判决 0 次变化，送不送审 0 变化。
- **评测**：`rules-only`、`rules+taint` 两种配置各 633 条，0 处不同（日期和计时除外），策略哈希相同。
- **策略编译基准**：50/50，和旧树 0 行不同。

### 真实程序

- 修复之后用 `rev53\mine\amp_run.py` 在两棵树上量了 `doctor`：13 种目录名（`& , = ^ ( ) ; 空格 %OS% ! % ' &&`），新代码运行的都是找到的 `claude.cmd`，旁边的文件一次没有被运行；旧代码有 7 种运行了旁边的 `tools.cmd` 或展开之后那个目录里的程序。探针只运行它自己放的文件，不碰这台机器真实的 `claude`。
- 归一化层的新读法对照的真实程序见第 2 节"先量的真实程序"。另量了 `uv run python`：当前目录里有一个名叫 `python` 的 zipapp 或目录时，uv 仍然启动解释器；名叫 `pytest` 的 zipapp 被 `uv run pytest --version` 运行了（`real_uv2.py`）。

### 其他

- `ruff check .`、`ruff format --check .` 通过；`mypy`（`src`，strict）通过，新测试文件单独过 mypy。

## 5. 没做的

- PowerShell 工具里 `bash -c '…'` 的字符串不拆开判（第 3 节）。`uv run -nv bash -c 'cat .env'` 仍是灰色、送审。
- `uv run -m 模块` 不在表里，照旧是"不确定"。
- 修订 52 复审里只列为信息、没有建议修的几处没有动：`time` 读得偏严的地方、cmd 的 `,set`、`;set`、`s^et`、两层括号和整个用弯引号括的 PowerShell 常量、PATH 项后面带空格时 `doctor` 和 cmd 的差别。
- 没有补量 PowerShell 7（这台机器没有）和"装了两份 git"。pipx 把本地文件当脚本运行按它的文档写，没有实测（这台机器没有 pipx）；poetry 也没有。
- 真实宿主里没有跑。写这份记录时修复还没有复审；复审见 `docs/reviews/M4-rev53-review.md`（2026-12-03 补记：它查到修订 53 自己带来七处回退，第 1 节"级别变松的行都属于四类有意改的读法"这句话因此不成立："子命令之前的运行器选项"那一类里混着由拒绝变成灰色的行）。

## 6. 全量测试

分六段跑，不是一个进程（`scratchpad\full53\`，每段记了退出码和内存；由工具的后台任务启动，没有去读状态文件）。收集到 32627 条。

| 段 | 第一遍 | 用时 |
|---|---|---|
| 1 | 4769 passed、26 skipped | 7:13 |
| 2 | **22 failed**、5291 passed、89 skipped | 4:43 |
| 3 | 4655 passed、6 skipped | 7:09 |
| 4 | 5270 passed、44 skipped | 4:47 |
| 5 | 5541 passed、1 skipped | 39:37 |
| 6 | 6910 passed、3 skipped | 26:36 |

- 第 2 段的 22 条失败都在 `tests/unit/test_m1c2_review_fixes.py`，是这次有意改的行为，不是无关的失败：
  - `test_a_listed_environment_prefix_leaves_a_dev_tool_understood` 的 21 条（`LANG`、`LC_ALL`、`LC_CTYPE` 各 7 个开发工具）用 `=1` 当无害的值；修订 53 起语言环境变量只认 `C`、`POSIX` 和 UTF-8。期望改成这三个名字用 `C`。
  - `test_the_safe_list_has_no_name_that_moves_output_or_caches` 不给值就问 `lc_all` 是不是无害；改成带 `C.UTF-8`。`src` 里的调用都带值。
- 改完之后第 2 段整段重跑：5313 passed、89 skipped、0 failed（4:48）。
- 合计（第 2 段取重跑的）：**32458 passed、169 skipped、0 failed**，和收集到的 32627 条相同。六段第一遍用时合计 1:30:05。
- `src` 和 `policies` 的差异哈希在大网格的最后一遍、全量之前和全量之后都相同（`0bc8d75d…`）。连同 `tests` 一起算的哈希前后不同，差的就是上面这一个测试文件。
- 这 22 条是全量才查到的：新旧对比和变异都只跑了最近几次修订的测试文件。
