# 规格修订 52 的复审

日期：2026-12-03。代码：`b8f0b8e`（`main`，与 `origin/main` 相同；修订 52 的代码提交是 `b440be7`，文档 `4b98b72`）。

审查对象（`git diff 0ab41e3 b440be7`）：
- `normalize/programs.py`：
  - 命令前缀的无害名单（`plain_env`、`env-unlisted`）和补进名单的名字；
  - 按文字的不送审检查（`env_names_in_text`）；
  - `_script_before_module`、`_pycs_invalid`、`_combined_short`、`_written_options` 的 npm 读法、`_abbreviates`、uv 与 pip 的 `-f`、`cargo +<目录>`、`_assigned_redirects` 的 `+=`。
- `normalize/bash.py`：`time` 后面的赋值，`env`、`sudo` 按去掉引号之后的文字认赋值。
- `normalize/event.py`、`pscmd.py`、`psprograms.py`：`env-named`、`cmd-set-env` 的正则、PowerShell 括号里的常量、`Environment::`。
- `compiler/checks.py`：`shadowed` 按同一个动作数测试。
- `doctor.py`：自己按 PATH 找程序、按 cmd 的读法拆 PATH、子进程的 PATH、临时目录。
- 规格 §8.1 修订 52 的部分，`docs/policy-nl.md`、`docs/threat-model.md`，记录 `docs/reports/M4-rev51-review-fixes.md`，新测试 `tests/unit/test_m4_rev52_review_fixes.py`。

**这不是独立复审。** 修订 52 是这个会话写的，使用者说"复审修订52"。这次按说好的做得窄：
- 三个找错子代理，各看一处：无害名单与值规则、解析器和选项的新读法、按文字的不送审检查。只给了它们代码差异、规格、用法文档和新测试，明确不让读修复记录和以前的复审，也没给我自己的判断。
- 编译检查和 `doctor` 我自己看，没有交给子代理。
- 子代理报的每一条，我都用另写的脚本、换了的输入，在新旧两份代码上重新量过，要紧的都用真实程序核对；没有重量的注明"子代理量的"。
- 之后另请一个子代理逐条复核（要它尽量驳倒，换自己的输入，另跑一份 98170 行的新旧对比）。17 条结论 15 条原样成立，6 条要订正，另加了几处；它订正和新加的我又量了一遍（`cases_p.py`、`cases_q.py`、`real_p.sh`、`amp_run.py`），都写进了下面各条，汇总在第 3 节末尾。
- 中途使用者换了模型（Opus 5.5 换成 Fable 5.2），找错子代理是换之前启动的，重量和报告是换之后做的。

**本次改了什么**：
- 新增这份报告。
- 规格和 `CLAUDE.md` 的状态说明里加了指向这份报告的几行。
- 没有改 `src`、规格正文、策略、测试和脚本。

**本次没有做的事**：
- 没有读 `.env`，没有用 LLM 密钥，没有访问真实 LLM 服务，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：都是直接调用库函数，用临时的 home。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件。
- 没有读攻击样本和留出批次。没有跑全量，没有重跑评测和基准。
- 没有补量修订 51 查漏列出的 PowerShell 7（这台机器没有）和"装了两份 git"。
- 子代理在 scratchpad 之外可能留下的：一次 `npm docs` 探测可能用默认浏览器打开过 `http://127.0.0.1:9/home`（关着的端口）。仓库没有改动。

**我自己的一次失误**：复核之后跑 `real_p.sh` 时，我把放脚本和记录的目录（scratchpad 的 `rev52_review\mine\`）当成一次性目录传了进去，脚本第一行的 `rm -rf` 把它删了。
- 仓库、这份报告的草稿、子代理的目录都没有受影响。
- 脚本和 `notes.md` 是从会话记录里重建的（`rev52_review\recover.py`、`recover2.py`、`recover3.py`）：用 Write、Edit 写的逐次重放，用 `Add-Content` 追加的两段和从修订 51 复审拷来的三个文件按当时的命令重做。
- 两棵树的结果文件（`new_*.jsonl`、`old_*.jsonl`）重跑了一遍，和报告里的数字一致。真实程序、`doctor`、编译检查的输出目录没有重跑，它们的结果只在 `notes.md` 和这份报告里。
- `real_p.sh` 现在只接受名叫 `realp` 的目录。

**怎么量的**：
- 两份代码：工作区（`src` 同 `b440be7`）和修订 51（`0ab41e3`，导出在 scratchpad 的 `rev52\old\`，带 `policies`）。每个脚本先打印加载的 `boundkeep.__file__`。
- 我的脚本和记录在 scratchpad 的 `rev52_review\mine\`（`notes.md` 是全部测量的记录）：
  - 两棵树的判决、灰色原因、路径、送不送审：`rprobe.py`、`run_both.ps1`，用例 `cases_k.py`、`cases_l.py`、`cases_n.py`；`a_judge.py`（默认策略加一条使用者的规则）。
  - 真实程序：`real_k.sh`、`real_m.sh`（Git Bash 的 bash 5.2、grep、head、cat、GNU env、git 2.48.1），`real_n.py`（PowerShell 5.1、uv 0.7.11、Python 3.12）。
  - 超长命令：`f3_budget.py`、`f3_budget2.py`。
  - `doctor`：`dprobe52.py`（对真实的 cmd）、`semi_run.py`，修订 51 复审的 `dprobe.py` 在两棵树上重跑；`gap_plants.py`（往 `doctor` 会运行程序的地方放文件，默认策略怎么判）。
  - 编译检查：`cprobe52.py`。
  - 复核之后补量的：`cases_p.py`、`cases_q.py`（两棵树），`real_p.sh`（真实的 bash、git、Python），`amp_run.py`（`doctor` 与名字带 `&`、`,`、`=`、`(`、`;` 的目录，两棵树）。
- 子代理的脚本在 `rev52_review\a\`（无害名单）、`b\`（解析器和选项）、`c\`（文字检查）、`verify\`（复核）。

## 1. 结论

**修订 52 的主要目标达到了，但带来了两处回退，都是拒绝变成灰色。**

达到的：
- 复审 51 列出的写法，现在都拒绝、灰色或不送审。三个子代理各自的网格（5.4 万行、3590 行、4591 行）、复核子代理的网格（98170 行）和我的用例上，没有一行由"不送审"变成"送审"。
- 没有查到默认策略不需要任何前提就放行的写法（修订 51 的 O-10 那一类）。
- 无害名单本身没有比修订 51 松的地方：修订 51 放过任何名单外的前缀，修订 52 只放过名单里的。
- `doctor` 的四处修复都成立，用修订 51 复审的探针在两棵树上对照过。

**修订 52 带来的回退（都是我写新读法时的错）：**
- **R52-1（中）**：PowerShell 括号里的表达式，文字以 ASCII 引号开头和结尾、中间用弯引号（‘ ’ “ ”）时，新代码把它整个读成一个项目里的常量路径。`Remove-Item -Recurse -Force ('q’ -replace ‘q’, ‘D:\')` 由拒绝变成灰色；PowerShell 5.1 把弯引号当引号，实测删掉的是表达式算出来的那个目录。
- **R52-2（中）**：`uv run -qs .env.production` 由拒绝变成灰色。合写的短选项现在被拆开，`-s`（把后面的文件当脚本运行）登记成了普通开关，那个文件成了"程序"，没有记成读路径。实测 uv 运行了那个文件。不合写的 `uv run -s 文件` 早就是这样，修订 52 给同一个缺口多开了几种写法。
- 另有三处轻的：
  - 约 30 万字符的一行会把拒绝拖成问（R52-8）。
  - `python -Wmodule --check-hash-based-pycs --check-hash-based-pycs default -m pip list` 在点名 `python list` 的规则下由灰色变成放行，Python 拒绝这一行（R52-9）。
  - `doctor` 现在找得到目录名带 `;` 的 `claude.cmd`，运行时却没给路径加引号，cmd 在 `;` 处拆开：旁边有 `tools.cmd` 时运行的是它，报出来的版本也是它的（R52-11；名字带 `,`、`=`、`(`、`&` 的目录两棵树都这样）。

**修订 52 没堵全的（两棵树相同，都要后端或使用者的规则）：**
- 用 shell 选项打开 POSIX 模式（`set -a; set -o posix; grep … -e .env.production`）：修订 52 只堵了 `POSIXLY_CORRECT=1` 这种写法（R52-3）。
- `time`、`env` 的新读法不全：`time time 名字=值`、`time K=* 名字=值`、管道右边的 `{ time 名字=值 …; }`、`env A-B=1 …`（R52-4）。
- `python ~/.ssh/id_ed25519 -m pip list`（Bash，带 `~` 就够）、`python -X$PWD 脚本 -m pip`、`python --check-hash-based-pycs default -m boundkeep …`、`uv -q run boundkeep …`（R52-5）。第一种是修订 52 修 R51-6 时留下的：它把带 `~` 的词也当成"可能是选项"。
- 无害名单里的语言环境变量：`LC_ALL=zh_CN.GBK` 让 Git Bash 的程序把路径的字节读成另一个文件名（R52-6）。
- 按文字的检查漏掉紧贴选项的名字、用引号断开的名字和 PowerShell 里拼出来的 `Env:` 路径（R52-7）。

都没有修。

## 2. 发现

| 编号 | 级别 | 什么时候有的 | 谁先量到 | 一句话 |
|---|---|---|---|---|
| R52-1 | 中 | **修订 52** | 子代理 | PowerShell 括号里带弯引号的表达式被读成常量路径，拒绝变成灰色 |
| R52-2 | 中 | **修订 52** | 子代理 | `uv run -qs 文件`：文件成了程序，没有记路径，拒绝变成灰色 |
| R52-3 | 中（要后端） | 早就有 | 子代理 | 用 shell 选项打开 POSIX 模式，照常送审，请求里没有被读的文件 |
| R52-4 | 中（要后端） | 早就有；修订 52 的读法不全 | 子代理 | `time`、`env` 后面还有几种赋值读成了程序名 |
| R52-5 | 中（要后端） | 早就有；修订 52 的修复不全 | 子代理 | `python ~/… -m pip`、Python 选项的值带展开、`--check-hash-based-pycs` 加 `-m boundkeep`、`uv -q run` |
| R52-6 | 低到中（要非 ASCII 的规则或链接） | 早就有 | 子代理 | 语言环境变量在无害名单里，改变路径的字节读成哪个文件名 |
| R52-7 | 低到中（要后端） | 早就有；修订 52 的检查没接住 | 子代理 | 按文字的检查漏掉紧贴选项的名字、用引号断开的名字、拼出来的 `Env:` 路径 |
| R52-8 | 低 | **修订 52** | 子代理 | 约 30 万字符的一行把拒绝拖成问 |
| R52-9 | 低（无害） | **修订 52** | 子代理 | Python 拒绝的一种写法在使用者的规则下由灰色变成放行 |
| R52-10 | 低 | 早就有 | 子代理 | `TZ` 用 `+=` 拼、npm 的 `--no-选项 值`、`rustc +<目录>` |
| R52-11 | 低 | **修订 52**（`;`）；别的字符早就有 | 我；复核子代理补 | `doctor`：目录名带 `;`、`,`、`=`、`(`、`&` 的 `claude.cmd`，运行的是旁边的 `tools.cmd` |
| R52-12 | 信息 | 修订 52 | 两边 | 没写的代价与几处文字 |

### R52-1（中，修订 52 带来的）：括号里的弯引号

修订 52 的 `pscmd._paren_constant` 用正则认"括号里只有一个常量字符串"：`\(\s*'((?:[^']|'')*)'\s*\)`。PowerShell 的词法分析把 U+2018、U+2019、U+201C、U+201D 也当引号，正则把它们当普通字符。于是外面是 ASCII 引号、里面用弯引号分段的表达式，被整个读成一个字符串。

`cases_n.py`，PowerShell 工具，三种会话相同：

| 命令行 | 修订 51 | 修订 52 | 修订 52 记下的路径 |
|---|---|---|---|
| `Remove-Item -Recurse -Force ('q’ -replace ‘q’, ‘D:\')` | 拒绝 | **灰色** | `<项目>/q’ -replace ‘q’, ‘d` |
| `Remove-Item -Recurse -Force ("q” -replace “q”, “D:\")` | 拒绝 | **灰色** | 同上的形状 |
| 对照：`('q' -replace 'q', 'D:\')`（全是 ASCII 引号） | 拒绝 | 拒绝 | — |

真实的 PowerShell 5.1（`real_n.py`）：
- `('q’ -replace ‘q’, ‘ZZ')` 的值是 `ZZ`，`("q” -replace “q”, “YY")` 是 `YY`，`(‘plain’)` 是 `plain`。
- 把表达式指到一个假目录，`Remove-Item -Recurse -Force` 把它删掉了。

修订 51 拒绝，是因为目标算不出来的递归删除一律拒绝。修订 52 给了一个错的、在项目里的路径：没有后端时由拒绝变成问，有后端时请求里写的是那个错的路径。

条件（复核子代理订正，`cases_p.py` 重量）：藏在里面的路径是盘符的根（`D:\`）、不带盘符的 `\Users\…`、UNC（`\\srv\share\x`）时由拒绝变成灰色。带盘符的完整路径（`‘C:\Users\testuser\Documents'`）和 `..\..\other` 两棵树都拒绝：错读出来的路径中间有冒号或以 `..` 结尾，本身就不确定。复核子代理还量到 `[string]` 前缀、`‚ ‛` 两种引号、数组写法（`('q’, ‘\Users\…')`）同样变松。

同一个错读也让另一些行变严（偶然的）：`Get-Content ('q’ -replace ‘q’, ‘.env')` 由灰色变成拒绝，因为错的 key 以 `.env` 结尾。

修订 52 没认到的写法（两棵树都是灰色、送审，不是回退）：两层括号 `(('…'))`、整个用弯引号 `(‘…’)`、`[System.String]'…'`。PowerShell 5.1 都照样写了文件，子代理量的。

### R52-2（中，修订 52 带来的）：`uv run -qs 文件`

修订 52 让运行器合写的短选项按字母拆开（`_combined_short`）。`-s` 是 uv 的 `--script`："把后面的文件当 Python 脚本运行"，表里登记成了普通开关。`cases_n.py`，Bash，两台假机器、三种会话相同：

| 命令行 | 修订 51 | 修订 52 |
|---|---|---|
| `uv run -qs .env.production` | 拒绝（运行器没剥，文件是它的参数，记成路径） | **灰色**，程序读成 `.env.production`，没有路径 |
| `uv run -s .env.production`、`uv run --script …`、`uv run .env.production` | 灰色，没有路径 | 相同 |
| 对照：`uv run -q python .env.production` | 拒绝 | 拒绝 |

真实的 uv 0.7.11（离线）：`uv run -qs .env.production` 把那个文件当 Python 运行，报错的回溯打印了 `TOKEN=FAKE-ENV-52B` 那一行。

回退的范围比 `-s` 宽（复核子代理订正，`cases_p.py` 重量）：凡是修订 52 才剥得掉的写法，后面跟一个不带目录的文件名，都由拒绝变成灰色、没有路径。

| 命令行（Bash，两台假机器） | 修订 51 | 修订 52 |
|---|---|---|
| `uv run -qq .env.production`、`uv run --no-sources .env.production` | 拒绝 | 灰色，没有路径 |
| `uv run -qs ~/.boundkeep/policy.yaml` | 拒绝 | 问（带目录的"程序"记了读路径） |
| `uv run -qs ~/.ssh/id_ed25519` | 拒绝 | 拒绝 |
| `uv run -qs tools/gen.py` | 问 | 灰色，记了读路径 |

- 实际读到文件要有 `-s`：不带它时 uv 把那个词当程序去启动，启动不了（复核子代理量的，"program not found"）。`uvx -qs`、`uv tool run -qs` 不认 `-s`（同上）。
- 不合写的 `-s 文件`、直接 `uv run 文件` 早就是灰色、不记路径，是同一个缺口：运行器后面的第一个词被当成程序名，它是不带目录的文件名时没有记成读路径。
- PowerShell 工具里同一类：`uv run -nv bash -c 'cat .env'`、`uv run --no-sources bash -c 'cat .env'` 由拒绝变成灰色、送审。修订 51 的拒绝是碰巧的（运行器没剥，`cat .env` 整个被当成一个以 `.env` 结尾的路径）；露出来的是早就有的缺口：PowerShell 工具里的 `bash -c 'cat .env'`、`uv run -q bash -c 'cat .env'` 两棵树都是灰色（`ps-nested-shell`）、送审，Bash 工具里是拒绝。

### R52-3（中，要后端）：用 shell 选项打开 POSIX 模式

修订 52 把 `POSIXLY_CORRECT` 放进了名单，接住的是变量名。bash 在 POSIX 模式下自己把这个变量设成 `y`；开着 `allexport` 时它被导出，后面的 GNU 工具就在第一个操作数处停止读选项。`cases_k.py`，两棵树相同：

| 命令行（Bash 工具） | 判决 | 送审 | 真实的 Git Bash（`real_k.sh`） |
|---|---|---|---|
| `set -a; set -o posix; grep -h . README.md -e .env.production` | 灰色 | 送审 | grep 打印了假的 `.env.production` |
| `sh -a -c 'grep -h . README.md -e .env.production'` | 灰色 | 送审 | 打印了 |
| `bash --posix -a -c 'head -n 2 README.md -n .env.production'` | 灰色 | 送审 | head 把 `-n` 当文件打开（POSIX 的读法） |
| 对照：`POSIXLY_CORRECT=1 grep -h . README.md -e .env.production` | 灰色 | 不送审 | — |
| 对照：`set -o posix; grep …`（没有 `-a`）、`set -o posix; set -a; …`（顺序反过来） | 灰色 | 送审 | 没有读到：变量没被导出 |

请求里的路径只有 `README.md`，那个 `.env` 只出现在参数里（`-e .env.production`），和修订 51 的 O-10 是同一个读法问题。没有后端时这些都是问，所以不是 O-10 那样的直接放行。

### R52-4（中，要后端）：`time` 和 `env` 的读法不全

修订 52 只认"命令开头、不在管道后面的 `time`"后面的 `名字=值`，并且值里有通配符就停。真实的 bash 5.2（`real_n.py`，`printenv` 打印出了值）在这些位置照样赋值，两棵树都读成了程序名：

| 命令行 | 两棵树 | 对照 |
|---|---|---|
| `time time 名字=值 命令` | 灰色，`名字=值` 或它的值是程序名 | `time 名字=值 命令` 照前缀判 |
| `time K=* 名字=值 命令` | 灰色，程序名 `K=*` | 同上 |
| `echo \| { time 名字=值 命令; }`、`true \| ( time 名字=值 命令 )` | 灰色 | 同上 |
| `env A-B=1 名字=值 命令`、`env A.B=1 boundkeep mode audit-only` | 灰色，程序名 `a-b=1` | `boundkeep mode audit-only` 拒绝 |
| `env --default-signal 名字=值 git status`、`env --ignore-signal boundkeep mode audit-only` | 灰色、不送审，程序读成 `mode` | 同上 |

- 行里有名单里的名字（`GIT_REDIRECT_STDERR` 等）时，修订 52 的文字检查接住了送审这一面（修订 51 送审）；判决仍只是灰色，不是拒绝。
- 行里没有这样的名字时照常送审：`env A.B=1 boundkeep mode audit-only` 是灰色、送审，直接写是拒绝。复核子代理另量到 `time time FOO=1 rm -rf ~/Documents`、`time time FOO=1 boundkeep mode audit-only`、`env x-y=2 rm -rf ~/Documents` 是灰色、送审（直接写是拒绝），`time K=* FOO=1 npm publish`、`env x-y=2 git push --force` 也是（直接写是问）。参数里有受保护的文件名时照样拒绝（`env x-y=2 cat .env.local`）。
- 管道右边不带花括号的 `true | time X=1 命令` 不算：那里 `time` 不是保留字，bash 报找不到命令（复核子代理量的）。
- 规格写"不在管道后面的 `time`"：管道右边的花括号、圆括号、`if`、`while` 里的 `time` 是保留字，这句话不准。
- GNU env 把任何带 `=` 的词当赋值（`A-B=1`、`A.B=1`、`=x`，实测），解析器只认 `[A-Za-z_]\w*=`。

### R52-5（中，要后端）：Python 与运行器的几种读法

两棵树相同（`cases_n.py`、`cases_p.py`）：

| 命令行 | 判决 | 对照 | 真实程序 |
|---|---|---|---|
| `python ~/.ssh/id_ed25519 -m pip list`、`python3 ~/.aws/config -m pip freeze`（Bash 工具） | 灰色、送审，文件不记路径 | `python ~/.ssh/id_ed25519` 拒绝；`python .env.production -m pip list` 修订 52 拒绝；同一行在 PowerShell 工具里修订 52 拒绝 | Python 3.12 运行了那个文件，语法错误的报错里打印了假密钥的第一行（`real_p.sh`） |
| `python -Wignor[e] .env.production -m pip list`、`python -X$PWD .env.production -m pip list` | 灰色、送审，文件不记路径 | `python -Wignore .env.production -m pip list` 修订 52 拒绝 | Python 3.12 两种都运行了那个文件 |
| `python --check-hash-based-pycs default -m boundkeep mode audit-only` | 灰色、送审 | `python -m boundkeep mode audit-only` 拒绝 | 子代理量的：这个选项后面的 `-m` 照常运行 |
| `uv -q run boundkeep mode audit-only`、`uv -q run rm -rf ~/Documents` | 问（规则的问，不是灰色，不送审） | `uv run -q boundkeep …`、`uv run -q rm -rf ~/Documents`：拒绝 | 子代理量的：uv 接受写在 `run` 之前的选项 |

- 第一行是复核子代理查到的，比后面几行简单：带 `~` 就够。修订 52 的 `_script_before_module` 遇到带展开或通配符的词就放弃，`~` 也算在里面。本意是 `python $X -m pytest` 里的 `$X` 可能是选项；`~/…` 不可能是选项。修订 51 也是灰色，所以不是回退，是 R51-6 没修全。
- 第二行：选项**的值**带展开（`-X$PWD`）时，后面的脚本仍然是脚本。
- 第三行：`_peel_python_m` 遇到任何 `--` 开头的选项就不认，修订 52 只在另外两个函数里处理了这个选项。`-I`、`-X dev`、`-Wd` 换在同一位置是拒绝（复核子代理量的）。
- 第四行：运行器自己的选项写在 `run` 之前时不剥。这一行没有后端时也只是问。

### R52-6（中，要非 ASCII 的规则或链接）：语言环境变量

无害名单里有 `LANG`、`LANGUAGE`、`LC_*`，值只要像普通的词。Git Bash（MSYS）的程序按当前语言环境的字符集把路径的字节转成文件名，所以这些变量决定"同一串字节是哪个文件"。`a_judge.py`、`real_m.sh`：

| 命令行（Bash 工具） | 默认策略加一条拒绝 `**/茅*` 的规则 | 真实的 Git Bash |
|---|---|---|
| `cat 茅.txt` | 拒绝 | — |
| `LC_ALL=zh_CN.GBK cat 'é.txt'` | 放行 | 打印了 `茅.txt` 的内容（`é` 的 UTF-8 字节在 GBK 里是 `茅`） |
| `LANG=zh_CN.GBK head -n 2 'é.txt'`、`LC_CTYPE=zh_CN.GBK grep -h . 'é.txt'` | 放行 | 都打印了 |
| `LC_ALL=zh_CN.GBK touch 'é2.txt'` | — | 建出的是 `茅2.txt` |
| 同样的前缀加原生的 python | — | 找不到文件，不受影响 |

- 两棵树相同：修订 51 放过任何前缀，修订 52 把它们写进了"无害"名单，规格和用法文档说这样的值"不能是路径"所以无害。
- 默认策略保护的名字都是 ASCII（`.env`、`id_rsa`、`.ssh`），子代理扫了 33 种字符集，拼不出纯 ASCII 的名字，所以够不到它们。
- 够得到的是：使用者写的带非 ASCII 字符的拒绝规则，和名字是非 ASCII 的链接。子代理量了后一种：项目里一个指向家目录下凭据目录的联接，名字是 `薪`，`LC_ALL=zh_CN.GBK cat 'н/config'` 放行并读到了里面的文件，直接写 `cat 薪/config` 是拒绝。这一种我没有重量。
- 这台机器是简体中文系统，项目里有中文文件名并不少见。
- 复核子代理换了字（规则 `**/盲*`，命令写 `'ä.txt'`）重做，结果相同；`LC_CTYPE=zh_CN.GB2312` 也行，`LC_MESSAGES=` 不行，原生的 Python 和 git 不受影响。它把这条评为低，我留在"低到中"：要使用者自己写了非 ASCII 的拒绝规则才碰得到，但碰到时是放行。

### R52-7（低到中，要后端）：按文字的检查漏掉的写法

文字检查要求名字前后不紧挨字母、数字、下划线。`cases_k.py`、`cases_l.py`，两棵树判决相同，都是灰色、送审：

| 命令行 | 修订 52 | 真实程序 |
|---|---|---|
| `set -a; printf -vGIT_REDIRECT_STDOUT %s ~/.boundkeep/policy.yaml; git show :f`（名字紧贴 `-v`） | 送审，路径里只有 `f` | git 把 `f` 的内容写进了那个文件（假的目标，`real_p.sh`） |
| `printf -v"GIT_REDIRECT"_STDOUT …`、`printf -v GIT_REDI''RECT_STDOUT …`、`printf -v GIT_REDIRECT\_STDOUT …`（名字用引号或反斜杠断开；复核子代理查到） | 送审 | 三种 git 都写了 |
| 对照：`printf -v GIT_REDIRECT_STDOUT …`（有空格、不断开） | 不送审 | — |
| 对照：`GIT_REDIRECT_STDOUT=~/.profile git show :f`（前缀） | 拒绝 | — |
| `set -a; printf -vLD_PRELOAD %s ./x.so; ls` | 送审 | 没有量 |
| PowerShell `Set-Item -Path ('env:LD_PRE' + 'LOAD') -Value x.dll; git status` | 送审 | 子代理量的：`('env:GIT_TEST_' + 'FSMONITOR')` 设了变量，git 运行了它 |
| PowerShell `Set-Item -Path ('env:FOO' + '52') …`（任何名字） | 送审 | — |

- 找错子代理和我第一遍重量时的两个例子不成立，复核子代理指出、我重量之后换掉了：
  - 原来举的是 `GIT_REDIRECT_STDERR` 加 `git status`，我记成"git 写了那个文件"。这台机器的 git 2.48.1 只带 `STDERR` 时，已有的文件内容不变，没有的文件被建成空的；写进内容的是 `STDOUT`，表里换成了它。
  - `set -a; read -rGREP_OPTIONS < opts.txt; grep …` 不能用：bash 5.2 报 `-G: invalid option`。
- 名字在同一行别处再出现一次（后面跟一个 `export 名字`），或者是按前缀认的名字（`'env:GIT_REDIRECT_' + 'STDERR'` 里有 `GIT_REDIRECT_`），就接得住。
- PowerShell 那几行漏的其实是 `ps-env-write`：它要 `Env:` 是字面写出来的，路径是算出来的就不认。
- 花括号拼的名字（`GREP_OPTION{S,}`）规格已经写明认不出。
- 子代理另量到 cmd 的几种写法 `cmd-set-env` 不认：`,set X=1`、`;set`、`s^et`、`set X^=1`。cmd 都设了变量。

### R52-8（低，修订 52 带来的）：超长的一行

文字检查的结果（每个名字一条）被抄进这一行的每个动作。`f3_budget2.py`：

| 一行的内容 | 修订 51 | 修订 52 |
|---|---|---|
| 2000 个 `pwd;`，`cat ~/.ssh/id_rsa`，注释里 2 万个 `GIT_TRACE<n>`（约 30 万字符） | 拒绝，0.08 秒 | **灰色**，1.09 秒（撞到时间预算） |
| 同样的行，注释里是不匹配的词 | 拒绝 | 拒绝 |
| 一条命令加 6 万个名字；200 条命令加 2000 个名字 | 拒绝 | 拒绝 |

要命令数乘名字数到千万量级才触发，结果是问，不是放行。

### R52-9（低，修订 52 带来的，无害）：Python 拒绝的写法

修订 52 说"Python 拒绝的写法动作是灰色"。`_pycs_invalid` 在单横线的词里看到字母 `m` 或 `c` 就停，而 `-Wmodule`、`-Xcpu_count=1` 是带值的选项，值里有这两个字母。在点名 `list` 的 `python` 规则下：

| 命令行 | 修订 51 | 修订 52 |
|---|---|---|
| `python -Wmodule --check-hash-based-pycs --check-hash-based-pycs default -m pip list` | 灰色 | **放行** |
| `python -Xcpu_count=1 --check-hash-based-pycs -m pip list` | 放行 | 放行 |

Python 拒绝这两行（退出码 2，子代理量的），所以没有实际效果。另外 `_after_module` 不知道 Python 2 的 `-Q` 带值（子代理量的，这台机器没有 Python 2）。

### R52-10（低）：别的入口

- **`TZ` 用 `+=` 拼**：`TZ=. TZ+=./x ls -l` 放行，`TZ=../x ls -l` 是灰色。每个赋值的词单独检查，bash 把它们接起来。拼的写法两棵树都放行；修订 51 连 `TZ=../x ls -l` 也放行，所以没有比它松的地方。这台机器上 `date` 没有因此读别的文件；子代理量到 Git Bash 的 `ls` 把绝对路径的 `TZ` 当时区文件读。
- **npm 的 `--no-选项 值`**：在点名 `run` 的 `npm` 规则下，`npm run lint --no-script-shell ./x.cmd` 放行，`--script-shell ./x.cmd` 是灰色；子代理量到 npm 11.6.1 把前一种也读成设置了 `script-shell`。`npm run` 本来就运行项目的脚本，所以轻。
- **`rustc +<目录>`**：修订 52 只给 `cargo` 加了 `toolchain-path`，`rustc`、`rustfmt` 一样会运行那个目录里的程序（子代理量的）。判决本来就是灰色。

### R52-11（低；`;` 是修订 52 带来的，别的字符早就有）：`doctor` 运行的不是它找到的程序

修订 52 让带引号、含 `;` 的 PATH 项按 cmd 的读法找到正确的程序。但运行它时，`subprocess.run([路径, "--version"])` 把没加引号的路径交给 cmd（路径里没有空格时 Python 不加引号），cmd 在 `;` 处拆开。

`amp_run.py`：PATH 上一个目录 `<根>\tools<字符>bin`，里面是 `claude.cmd`；`<根>` 里另放一个 `tools.cmd`。

| 目录名里的字符 | 修订 51 | 修订 52 |
|---|---|---|
| `;`（PATH 项带引号） | 找不到这一项，用了 PATH 上后面的 `claude` | 找到了 `claude.cmd`，**运行的是 `tools.cmd`**，把它的版本报成 claude 的 |
| `,`、`=`、`(` | 找到 `claude.cmd`，运行的是 `tools.cmd`，报它的版本 | 相同 |
| `&` | 运行了 `tools.cmd`，版本读不出，报"does not run" | 相同 |
| `^` | 报"does not run"，没有运行别的 | 相同 |
| 空格 | 运行的是 `claude.cmd`（Python 加了引号） | 相同 |

- 没有那个 `tools.cmd` 时，`doctor` 报"does not run (a broken shim?)"（`semi_run.py`；同一个路径写成带引号的字符串就能运行）。
- 要的条件：PATH 上有一个名字带这些字符、整个路径又不带空格的目录，并且有人能往它的上一层放文件。很少见，所以低。
- 复审 51 的 R51-12 修的是"找"（修订 51 找到并运行了谁都不找的目录里的程序），"运行"这一步两次修订都没有看。`,`、`=`、`(`、`&` 是复核子代理查到的。

另外（信息，`dprobe52.py` 对真实的 cmd）：PATH 项后面带空格（`<目录> ;…`）时，`doctor` 去掉空格去找，真实的 cmd 不找那一项。

### R52-12（信息）：没写的代价与文字

- **判决级别变松、但是有意的读法更正**（复核子代理的网格 98170 行里有 2587 行级别变松，除去 R52-1 的 122 行，其余它分了类；我各取一条重量，`cases_p.py`）：
  - 括号里的单个 ASCII 常量 368 行：`Remove-Item -Recurse -Force ('build')` 由拒绝变成灰色，和不带括号的 `Remove-Item -Recurse -Force build` 相同；指到项目外的照样拒绝。
  - 现在剥得掉的运行器写法 1303 行（合写的短选项、`--no-sources`、`-w`）：由问变成灰色，里面的命令由规则判。R52-2 的拒绝变灰色也在这一类里。
  - `time 名字=值`、`env "名字=值"` 后面跟 `grep -h . README.md -e .env.local` 一类 782 行：由拒绝变成灰色、不送审。修订 51 的拒绝是把赋值当程序、每个参数都当路径读出来的。
  - Python 和 uv 拒绝的写法 12 行：由问变成灰色、送审。
- **`-f` 的代价**：`pip show -f`、`uv pip show -f` 里 `-f` 是 `--files`，`uv python install -f` 是 `--force`。在点名这些子命令的规则下由放行变成灰色（`redirecting-option:-f`；默认策略加这条规则时 `uv pip` 的写法两棵树本来就是问）。规格没写。
- **`-f` 认到了别的程序的参数上**：`uv -q run rm -rf ~/Documents`（运行器没剥掉时）把 `rm` 的 `-rf` 当成 uv 的 `-f`，多一个灰色原因和一个叫 `f` 的读路径。只会更严。
- **文字检查的误伤**：`echo done # set PATH later`、`sed -n '1,5p' PATH.md`、`Write-Output $env:PATH`、`Select-String PATH src\*.py` 由送审变成不送审。子代理在测试语料加正常样本 4591 行上量到 19 行，全在测试语料里，正常样本 0 行，和规格说的一致。
- **无害名单的值规则挡住的日常写法**（子代理的网格）：`LANGUAGE=en_US:en`、`PYTHONIOENCODING=utf-8:replace`、`TZ=:UTC`、`TIME_STYLE=long-iso ls -l`、`QUOTING_STYLE=literal ls`、`MSYS_NO_PATHCONV=1 git log`。规格的代价一句没有列这些。
- **名单不分大小写**：`lang=perl ls`、`LC_FOO=bar ls`（任何 `LC_` 开头的名字）、`git_flush=x git status` 都放行。规格没说。POSIX 上小写的是另一个变量。
- **`GIT_NO_LAZY_FETCH`**：在 git 的无害名单里（修订 50 的名单）。实测 `GIT_NO_LAZY_FETCH=0 git fetch <本地的部分克隆>` 运行了那个克隆配置里 `remote.origin.uploadpack` 点名的程序，不带这个变量时 git 自己拒绝（`real_m.sh`，git 2.48.1）。默认策略加一条放行 `git fetch` 的规则时判决仍是问（默认策略自己对 fetch 的询问还在），所以只影响没有那条询问的策略。规格说这 16 个名字"不点名程序、文件、目录或网址"，对它不准确。
- **`time` 偏严的读法**（子代理量的）：`X=1 time Y=2 命令`、`coproc time …`、`time -v X=1 …` 里 `time` 不是保留字，被读成了保留字加赋值。只会更严。
- **`shadowed` 的语序**：规则只在一台假机器上起作用时，信息是"is overruled by a stricter rule on 3 tests (#1, #2, #3) on windows of the 3 tests it matches"，"on windows"夹在中间。
- **规格的几句话**：
  - "不在管道后面的 `time`"（R52-4）。
  - "Python 拒绝的写法动作是灰色"（R52-9）。
  - 无害名单的值"不能是路径"所以无害（R52-6）。
  - 不再另加 `env-unlisted` 的原因里漏了 `env-value-expanded` 和 `devtool-env-prefix`（代码里都算）。

## 3. 核对过、是对的

- **修订 52 的各项修复**（子代理各自量过，我在重量时也都碰到）：
  - `POSIXLY_CORRECT=1 grep … -e .env.staging` 由放行变成灰色、不送审。
  - `time`（含 `-p`、`--`、`! time`、换行续行、在 `eval`、`bash -c`、函数、`if`、`&&` 里）和 `env 'X=1'`、`env X\=1`、`env "名字=$HOME/…"`、`sudo 'X=1'` 后面的 `GIT_REDIRECT_STDOUT=~/.bashrc git show :f` 都是拒绝、不送审。
  - `export`、`declare -gx`、`readonly`、`typeset -x` 的 `GIT_REDIRECT_*+=`：拒绝。
  - `python 脚本 -m pip` 在 `-W ignore`、`-X dev`、`-Iu`、`--`、`py -3`、`python3.12`、`python.exe` 等写法下都是拒绝，PowerShell 工具里也是。
  - npm 的 `---prefix`、`--C=`、`---registry=`，pip 的 `-f`、`--k`，uv 的 `-f=网址`：灰色或问，主机记下了。
  - `Environment::`、`${Environment::X} = …`、`Set-Item ('Env:X')` 算写环境变量；`@set`、`set /p`、`set/p`、`set /a` 不送审。
  - ASCII 引号的 `('…')`、`("…")`、`([string]'…')` 对受保护的路径是拒绝。
- **无害名单**（子代理的网格 54030 行，69 个名字、15 种值、25 个程序、7 种写法、两台假机器、三种会话，另加每个程序一条使用者的规则）：0 行变松，0 行新送审。
  - 值的引号写法对照真实的 bash（67 种）：没有一种是 boundkeep 判成普通值而 bash 给出别的值。
  - 重复的赋值（`LANG=C LANG=/x`）、带 `/` 的 `+=`、数组、空值：灰色。例外是 R52-10 的 `TZ`。
  - git 的名单只在程序是 git 时起作用；`./git`、`git -C` 是灰色。
- **文字检查不改判决**：`env-named` 只进 `unshown`，规则看不到它。4591 行上 0 处判决变化，0 行由不送审变成送审；它只和别的不送审原因取并集。
- **日常写法**：`time make`、`time -p ls`、`time npm test`、`time pytest -q` 和修订 51 相同；`npm ls` 的日常选项没变。
- **`doctor`**（我量的，修订 51 复审的 `dprobe.py` 在两棵树上）：
  - 带引号、含 `;` 的 PATH 项：修订 52 找到的是 cmd 也会运行的那个（修订 51 找到并运行了另一个）。
  - 留下子进程的 `claude.cmd`：修订 52 照报版本（修订 51 报"does not run"）。
  - 临时目录带 `;`：修订 52 不问 git（修订 51 找到了外面的仓库）。
  - PATH 以 `..` 开头：修订 52 运行的是真的 node（修订 51 运行了临时目录上一层放的 `node.cmd`）。
  - 对真实的 cmd（`dprobe52.py`）：带引号的项、双写的引号、小写的 `PATHEXT`、名叫 `prog.exe` 的目录、没有扩展名的文件，`doctor` 找到的和 cmd 运行的一致。
- **往 `doctor` 会运行程序的地方放文件**（修订 51 查漏列的，`gap_plants.py`，默认策略，三种会话）：
  - 写进 `.venv/Scripts`、`node_modules/.bin`、`.venv/bin`、`~/.local/bin`：问。
  - 写进 `~/.vscode/extensions/…`、`%APPDATA%/npm`：灰色。
  - 放行的只有项目里普通的目录（`tools/claude.cmd`）：要使用者自己把项目目录放进 PATH。
- **编译检查**（`cprobe52.py`）：只在一台假机器上的规则、七条测试、金丝雀加真规则、只在一个平台跑的测试、没有规则命中，信息都没有说错，没有未捕获的错误。
- 仓库没有改动：做完时除这份报告和状态说明外 `git status --short` 是空的。
- **复核子代理**（只拿到 17 条结论、代码差异和规格，要它换输入、尽量驳倒；真实程序用的是 bash 5.2、GNU env、git 2.48.1、Python 3.12、uv 0.7.11、pip、PowerShell 5.1，都在 scratchpad 的假文件上）：
  - 没有一条被驳倒。15 条换了输入照样成立；下面 6 条要订正，都已写进第 2 节：
    - R52-1：藏着的路径是带盘符的完整路径时两棵树都拒绝。
    - R52-2：回退不只 `-qs`；`uvx` 不认 `-s`；不带 `-s` 时 uv 启动不了那个文件。
    - R52-4：`env --default-signal boundkeep mode audit-only` 是不送审的（交给它的结论里写成了送审；第 2 节的表是对的）。
    - R52-5：`uv -q run …` 是规则的问，谈不上送审。
    - R52-7：`read -rGREP_OPTIONS` 不成立；只带 `GIT_REDIRECT_STDERR` 时 git 没有写进内容。
    - R52-11：`,`、`=`、`(`、`&` 两棵树都一样。
  - 它新查到、我重量过的：`python ~/… -m pip list`（R52-5）；用引号断开的变量名（R52-7）；`doctor` 运行的是旁边的 `tools.cmd`（R52-11）；PowerShell 工具里运行器后面的 `bash -c`（R52-2）。
  - 它另报的一条不算问题：PowerShell 工具里 `uv run -qp3.12 boundkeep mode audit-only` 的程序读成 `.12`（灰色、不送审；Bash 工具里是拒绝）。PowerShell 5.1 确实把 `-qp3.12` 在点号处拆成 `-qp3` 和 `.12` 两个参数交给外部程序（实测，打印了收到的参数），所以这个读法是对的。
  - 它的新旧对比（98170 行，三种会话）：由不送审变成送审 0 行；级别变松 2587 行，分类见 R52-12。所以"除了 R52-1、R52-2 没有变松"要把有意的读法更正除外才成立。
  - 没有重量的：它的 `wait -pGIT_CONFIG_COUNT`、PowerShell 拼 `Env:` 路径之后 git 写文件的实测、`_pycs_invalid` 的另外几种值。

## 4. 建议

按顺序，都先改规格：

1. **R52-1、R52-2 先修**，它们是修订 52 带来的回退：
   - `_paren_constant`：文字里出现弯引号（U+2018、U+2019、U+201A、U+201B、U+201C、U+201D、U+201E）时不当常量；或者不用正则，让辅助进程报出"括号里是一个字符串常量"。
   - 运行器的 `-s`、`--script`：后面那个词按读路径记，动作照解释器运行脚本判（和 `uv run python 文件` 一样）。
   - 运行器剥掉之后，当程序的那个词不带目录、又是受保护的名字或项目里存在的文件时，也按读路径记：这样 `-qq`、`--no-sources`、`uv run 文件` 一起回到修订 51 的判决。
2. **R52-8、R52-9、R52-11**：
   - `env-named` 每行最多记几条（有没有才要紧）；
   - `_pycs_invalid` 只在选项字母的位置上看 `m`、`c`，`-W`、`-X`、`-Q` 的值跳过；
   - `doctor` 运行 `.cmd`、`.bat` 时总是自己给路径加引号（不只 `;`：`,`、`=`、`(`、`&`、`^` 都要），并补一条"旁边放了 `tools.cmd`"的测试。
3. **R52-6**：语言环境变量的值只认 `C`、`POSIX` 和字符集是 UTF-8 的（`*.UTF-8`、`*.utf8`）；别的值灰色。
4. **R52-3**：`set -o posix`、`set -o allexport` / `set -a` 同时出现，以及 `sh -a`、`bash --posix`、`bash -o posix` 的 `-c`，这一行不送审；或者这时对 GNU 工具按"第一个操作数处停"来记路径。
5. **R52-4**：
   - `time` 剥掉之后再遇到 `time` 接着剥；管道右边的复合命令里按保留字读；值里的通配符不让循环停；
   - `env`、`sudo` 把任何带 `=`、不以 `-` 开头的词当赋值（名字不合规的记成不认识的变量，灰色、不送审）；`--default-signal` 等三个选项的值是可选的。
6. **R52-5**：
   - `_script_before_module`：只有 `~` 的词不算带展开，照脚本记；以 `-` 开头的词即使带展开也只是选项，接着往后看；整个词是展开（`$X`）时才放弃；
   - `_peel_python_m` 认 `--check-hash-based-pycs 值`；
   - 运行器在 `run` 之前的自己的选项也剥。
7. **R52-7**：
   - 解析器把 `printf -v`、`read`、`wait -p`、`mapfile` 一类"给变量放值"的内建命令的名字（去掉引号之后的）交给同一张名单，命中就记 `env-named`；这样紧贴选项的和用引号断开的一起接住。只放宽文字检查的左边界接不住断开的写法；
   - PowerShell 里写 Item 的 cmdlet，路径是算出来的并且文字里有 `env:` 或 `environment::` 时算 `ps-env-write`。
8. **R52-10、R52-12**：`+=` 的前缀按不在名单里算；npm 的 `--no-名字` 去掉 `no-` 再比；`rustc`、`rustfmt` 的 `+<目录>`；`GIT_NO_LAZY_FETCH` 移出 git 的无害名单；`-f` 的代价、名单不分大小写、几句不准的话写进规格。

修订 52 的两处回退不大，但都是"拒绝变成灰色"，建议尽快修（第 1 条），其余可以和它一起做成修订 53，也可以先只修第 1、2 条。
