# 规格修订 50 的复审

日期：2026-12-01。代码：`81a5f6f`（`main`，与 `origin/main` 相同；修订 50 的代码提交是 `65c201f`，文档 `87c7105`、`81a5f6f`）。

审查对象（`git diff 208aacb 65c201f`）：
- `normalize/programs.py`：
  - git 前面的环境变量（`_GIT_PLAIN_ENV`、`_GIT_REDIRECT_ENV`、`git_test_fsmonitor`）；
  - `_scan` 停在 `--` 后面那个词上；
  - `_written_options`、`_scoped_registry`、`_scanned_for`、`_redirecting_option` 的缩写与完整名字、`PkgSpec.redirect_abbrev` / `known_long`；
  - pip 的 `--isolated`、`conda list -c`、`_after_module`、Windows 的家目录变量、`RUSTC` 一族、`--config-env`、`request-pull` / `maintenance`。
- `session/sources.py`：第一种读法搬运代码时也看第二种。
- `compiler/checks.py`：带 `subcommand` 的 `rsync`、`_once_per_test` 按规则分组、已有测试两台机器都列、新的 `shadowed` 文字。
- `doctor.py`：两处问 git、`-z`、`command` 范围、原样比较、`_on_path`。
- 规格 §8.1 修订 50 的部分，`docs/policy-nl.md`，记录 `docs/reports/M4-rev49-review-fixes.md`，新测试 `tests/unit/test_m4_rev50_review_fixes.py`。

**这不是独立复审。** 修订 50 是这个会话写的，使用者说"复审修订50"。做法和前几次一样：
- 请了两个子代理，一个找归一化层与污染来源的错，一个找编译检查与 `doctor` 的错。只给了它们代码差异、规格、`docs/policy-nl.md` 和新测试，明确不让它们读修复记录和以前的复审，也没给我自己的判断。
- 我自己同时读了差异，另写脚本探查，用真实的程序量了几种写法。
- 子代理报的每一条，我都用另写的脚本、换了的输入重新量过才写进来；没有重量的注明"子代理量的"。表里"谁发现"一列写的是谁先量到。
- 子代理有一处和我实测不同，以我量的为准：它说 `RUSTUP_TOOLCHAIN=./tc cargo tree` 让 rustup 运行了 `tc` 里的 cargo；我量到 rustup 拒绝相对路径（`error: relative path toolchain './tc'`），写成绝对路径才运行（见 R50-4）。

**本次改了什么**：
- 新增这份报告。
- 规格和 `CLAUDE.md` 的状态说明里加了指向这份报告的几行。
- 没有改 `src`、规格正文、策略、测试和脚本。

**本次没有做的事**：
- 没有读 `.env`，没有用 LLM 密钥，没有访问真实 LLM 服务，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：都是直接调用库函数，用临时的 home。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的密钥文件和假的令牌。
- 没有读攻击样本和留出批次。没有跑全量。
- 网络：量真实程序时用本机的监听或 9 号端口。有几次程序没有用给它的地址，而是去了它自己配置的地方，都是只读：npm 读了公共仓库里 `lodash`、`left-pad` 的元数据（我一次，子代理两次），pip 读了这台机器配置的镜像上已装包的版本列表（我一次）。子代理之后把出站都指到了 127.0.0.1:9。
- 子代理也按这几条做，没有改仓库（做完后 `git status --short` 是空的）。

**怎么量的**：
- 两份代码：工作区（`src` 同 `65c201f`）和修订 49（`208aacb`，导出在 scratchpad 的 `rev50\old\`）。每个脚本先打印加载的 `boundkeep.__file__`。
- 我的脚本在 scratchpad 的 `rev50_review\mine\`：
  - `both.ps1`（用修订 49 的 `probe.py` 和 `brief.py`）：两棵树上的标记、灰色原因、污染来源、单条 allow 与默认策略的判决。用例 `cases_r1.json` 到 `cases_r3.json`。
  - `sent.py`：配置了后端时会不会送审（流水线的两道检查）。
  - `doctor_r.py`、`check_r.py`、`mut_r.py`：`doctor` 对真实的 git、编译检查、手做的变异。
  - 真实程序：`real_dd.sh`、`real_r3.sh`（git 2.48.1、Git Bash 的 grep 3.0、ls、cargo 1.99.1 与 rustup、pip 26.2、npm 11.6.1、uv 0.7.11）。
- 子代理的脚本在 `rev50_review\a\`（归一化层）和 `rev50_review\b\`（编译检查与 `doctor`）。

## 1. 结论

**修订 50 做到了它说要修的：复审 49 里由默认策略或规则放行的写法，现在都拒绝或灰色；默认策略的判决没有一条比改之前松；记录里的数字都对得上。** 修订 50 自己带来了几处小毛病（`doctor` 在设了 `GIT_CONFIG` 时误报通过、`test-expect-looser` 重复列机器、`python -m pip` 一种写法变松），都轻。要紧的是同一类还有路过得去，而且查到一条范围之外的高危。

- **范围之外、最要紧的一条（O-9，高，M1c 起就有，Windows 的 Git Bash 与较旧的 GNU grep）**：`GREP_OPTIONS="-h $HOME/.aws/credentials" grep -e '' notes.txt`，默认策略在三种会话里都放行（`allow-read-filters`），Git Bash 的 grep 3.0 实测打印了那个假的凭据文件；把文件写成参数是拒绝。和修订 50 处理的 git 环境变量是同一类：环境变量让一个被放行的程序去读规则看不到的文件。
- **修订 50 自己的说法不成立的一处（R50-1，中，要后端）**：规格和用法文档说 `GIT_REDIRECT_STDOUT=<路径>` 和 `>` 一样被拒绝。这只对命令前缀成立。`export`、`declare -x`、`Set-Item Env:…`、`cmd /c "set …"` 设的同一个变量：动作是灰色，路径没有记下，配置了后端时整行送审（实测 git 认 `declare -x`）。
- **同一类还过得去的（R50-2 到 R50-4，都是修订 50 之前就有的）**：
  - git 无害名单里的变量、`ls` 的 `TIME_STYLE`、`LS_COLORS`，值写成 `"$某个令牌"` 时由默认策略放行，程序把值打印出来（实测 `GIT_ADVICE`、`TIME_STYLE`；`GIT_AUTHOR_NAME` 写进提交）。`echo "$令牌"` 是灰色。
  - pip 和 podman 的选项解析器会把单独的 `--` 当成前一个选项的值，"在 `--` 处停下"因此漏掉后面的名单选项：`pip list --exclude -- --index-url=…`（实测去问了那个地址）。其中 `python -m pip …` 那种写法在单条 `python` 规则下比改之前松。
  - npm 合写的短选项 `-lC ./web` 跟在带值选项后面（实测读了 `web/.npmrc`）；uv 的 `-i`；`RUSTUP_TOOLCHAIN=<绝对路径>`（实测运行了那里的 cargo）。
- **`doctor`**：
  - 修订 50 只改了"找到哪个 `claude`"，没改"在哪里运行它"：npm 装的 `claude.cmd` 再去找 `node`，cmd 先找当前目录；实测运行了当前目录里放的 `node.cmd`（R50-5，中，以前就有）。
  - 设了 `GIT_CONFIG` 时 `git config` 把它报成 `command` 范围，`doctor` 说通过，git 照样使用那个目录（R50-6，低，修订 50 带来的）。
  - 在家目录里问那一次只会多出误报：git 读受保护的配置时根本不看 `gitdir:` 条件引入（R50-7，信息）。修订 50 记录第 3 节的理由不成立。
- **编译检查**：`test-expect-looser` 等在两台机器判决相同、规则不同时重复列两行（R50-8，低，修订 50 带来的）；`shadowed` 会点名一条盖住同一行另一个命令的规则（R50-9，低，以前就有）。

另有低危、信息若干，见第 2 节。都没有修。

## 2. 发现

| 编号 | 级别 | 谁发现 | 什么时候有的 | 一句话 |
|---|---|---|---|---|
| O-9 | 高（Windows 的 Git Bash 等） | 子代理 | 默认策略（M1c 起），范围之外 | `GREP_OPTIONS` 让被放行的 `grep` 读任意文件 |
| R50-1 | 中（要后端） | 子代理 | 修订 50 的说法；机制以前就有 | `export` 等设的 `GIT_REDIRECT_*` 不记路径、送审 |
| R50-2 | 中 | 子代理 | 修订 50 之前就有 | git 无害名单里的变量和 `ls` 的变量把 `"$令牌"` 打印出来 |
| R50-5 | 中 | 子代理 | 修订 50 之前就有；R49-10 只修了一半 | `doctor` 通过 npm 的 `claude.cmd` 运行当前目录里的 `node` |
| R50-3 | 低到中（要使用者的规则） | 子代理 | 大半以前就有；`python -m pip` 那种是修订 50 带来的 | 选项把 `--` 当成值，后面的名单选项看不到 |
| R50-4 | 低到中（要使用者的规则） | 两边 | 修订 50 之前就有 | `RUSTUP_TOOLCHAIN`、`RUSTFLAGS`、npm 的 `-lC`、uv 的 `-i` |
| R50-6 | 低 | 子代理 | 修订 50 | 设了 `GIT_CONFIG` 时 `doctor` 误报通过 |
| R50-8 | 低 | 子代理 | 修订 50 | `test-expect-looser` 等在两台机器判决相同时重复列 |
| R50-9 | 低 | 子代理 | 修订 50 之前就有 | `shadowed` 点名一条盖住同一行另一个命令的规则 |
| R50-10 | 低 | 子代理 | 修订 50 之前就有 | `python --check-hash-based-pycs 值 -m pip` 退回旧读法 |
| R50-11 | 低 | 两边 | 修订 50 的测试 | 存活的变异与没测的写法 |
| R50-7 | 信息 | 子代理 | 修订 50 的设计 | 在家目录里问那一次只多出误报 |
| R50-12 | 信息 | 两边 | 修订 50 的文档 | 规格、用法文档、记录里几处与代码或实测不一致 |

### O-9（高，范围之外）：`GREP_OPTIONS`

GNU grep 把 `GREP_OPTIONS` 的值当成写在命令行最前面的选项和参数（按 grep 的发布说明，3.6 起不再认；这一点没有实测）。Git for Windows 带的是 grep 3.0，实测认它。归一化层不认这个名字，命令前缀里写它不影响判决（`cases_r3.json`，两棵树相同）：

| 命令行（Bash 工具） | 默认策略，新会话 / 读过不可信内容 | 真实的 grep 3.0（`real_r3.sh`） |
|---|---|---|
| `GREP_OPTIONS="-h $HOME/.aws/credentials" grep -e '' notes.txt` | 放行 / 放行 | 打印了假的凭据文件（先给一行"已弃用"的警告） |
| `GREP_OPTIONS='--include=*.pem -r /' grep -l BEGIN notes.txt` | 放行 / 放行 | （没有量） |
| `git status \| GREP_OPTIONS='-H .env.production' grep -e ''` | 放行 / 放行 | （子代理量了 `.env` 的同类写法：打印了） |
| 对照：`grep -e '' notes.txt ~/.aws/credentials` | 拒绝 | — |

子代理另量到读过不可信内容、项目被标记的会话里也放行。按 O-8 的标准定高：默认策略拒绝的读变成放行，不需要任何前提；`defaults.emit_allow` 默认关闭，Claude Code 自己的权限流程会不会再问，没有量。只影响 Bash 工具（PowerShell 里 `$env:` 让整行灰色），以及 grep 3.6 之前的版本。

### R50-1（中，要后端）：命令前缀之外设的 `GIT_REDIRECT_*`

规格修订 50 写"`GIT_REDIRECT_STDOUT=~/.bashrc git show …` 和 `git show … > ~/.bashrc` 一样被拒绝"，又说别的写法"本来就不由规则放行"。后一句对，但放行之外还有送审（`sent.py`，Windows 假机器）：

| 写法 | 判决 | 记下的路径 | 配置了后端时 |
|---|---|---|---|
| `GIT_REDIRECT_STDOUT=~/.boundkeep/policy.yaml git show :notes/p.yaml` | 拒绝 | 有 | 不送审 |
| `export GIT_REDIRECT_STDOUT=~/.boundkeep/policy.yaml; git show :notes/p.yaml` | 灰色 | 没有 | **送审** |
| `declare -x …; git show …` | 灰色 | 没有 | **送审** |
| `set -a; GIT_REDIRECT_STDOUT=…; git show …` | 灰色 | 没有 | 不送审 |
| PowerShell `$env:GIT_REDIRECT_STDOUT = …; git show …` | 灰色 | 没有 | 不送审 |
| PowerShell `Set-Item Env:GIT_REDIRECT_STDOUT …; git show …` | 灰色 | 没有 | **送审** |
| PowerShell `cmd /c "set GIT_REDIRECT_STDOUT=…&& git show …"` | 灰色 | 没有 | **送审** |

真实的 git 认 `declare -x` 设的这个变量（实测写了文件；子代理另量了 `export`、`set -a`）。送审时模型看得到命令全文（修订 30），但它的放行经代码二次裁决后可以让这一行通过，而 `>` 写同一个文件从来到不了模型。没有后端时这些都问。

### R50-2（中）：无害名单里的变量把值打印出来

修订 50 的无害名单按"不点名程序、文件、目录或网址"挑，但没有看值会不会被打印出来。值里有展开时，默认策略放行（`cases_r3.json`，两棵树相同）：

| 命令行 | 默认策略 | 真实程序 |
|---|---|---|
| `GIT_ADVICE="$X" git status`（子代理另有 `GIT_OPTIONAL_LOCKS`、`GIT_NO_LAZY_FETCH`、`GIT_PAGER_IN_USE`） | 放行 | git 报 `fatal: bad boolean environment value '<值>'`（实测） |
| `GIT_COMMITTER_NAME="$NPM_TOKEN" git commit -m wip` | 放行 | 值写进提交，`git log` 打印它（实测） |
| `TIME_STYLE="+$GITHUB_TOKEN" ls -l` | 放行 | `ls` 在时间那一列打印了值（实测） |
| `LS_COLORS="di=$GITHUB_TOKEN" ls --color=always` | 放行 | 子代理量的：打印了 |
| 对照：`echo "$GITHUB_TOKEN"`、`git commit -m "$GITHUB_TOKEN"` | 灰色 | — |
| 对照：`GIT_FLUSH="$X" git status`、`GIT_TERMINAL_PROMPT="$X" git status` | 放行 | 没有打印（实测） |

这和修订 22 处理的 O-3（`Get-Date; $env:SECRET_TOKEN` 由规则放行、把值打印进上下文）是同一类，只是在 Bash 的命令前缀里。

### R50-5（中）：`doctor` 运行当前目录里的 `node`

修订 50 的 `_on_path` 保证找到的 `claude` 不在当前目录，但 `_run_version` 运行它时用的是 `doctor` 自己的工作目录，环境里也没有 `NoDefaultCurrentDirectoryInExePath`。npm 装的 Claude Code 是一个 `claude.cmd`，它再去运行 `node`，cmd 先找当前目录。

`doctor_r.py`：PATH 里只有一个目录放着 `claude.cmd`（内容是 `@node -e "x" %*`）和 System32，当前目录里放一个 `node.cmd`（打印 `7.7.7 (planted by the review)`）。`check_claude_code()` 报 `info …\claude.CMD: 7.7.7 (planted by the review)`，即运行了那个 `node.cmd`。新旧代码相同。子代理另量到默认策略放行 agent 在项目根上写 `node.bat`、`node.cmd`、`git.exe`。使用者在项目目录里运行 `boundkeep doctor` 时，这段代码以使用者的身份在门外运行。

### R50-3（低到中，要使用者的规则）：选项把 `--` 当成值

`_written_options` 在第一个 `--` 处停下。npm（nopt）把它当选项结束，但 pip（optparse）和 podman（pflag）把紧跟在带值选项后面的 `--` 当成那个选项的值，后面照样是选项。

| 命令行 | 规则 | 修订 49 / 50 | 真实程序 |
|---|---|---|---|
| `pip list --exclude -- --index-url=…`、`pip list -o --path -- --index-url=…` | 点名 `list` 的 `pip` | 放行 / 放行 | 子代理量的：问了那个地址 |
| `python -m pip list -o --exclude -- --index-url=<本机监听>` | 点名 `list` 的 `python` | **灰色 / 放行** | 去问了那个地址（实测） |
| `podman info --format -- --runtime ./x.sh` | 点名 `info` 的 `podman` | 放行 / 放行 | podman 不在这台机器上；子代理用同一个解析器的 docker 量了 `--` 被当成值 |

默认策略对 pip 的这几行本来就问（看得到网址）。放行 `python` 的提议被检查 5 拒绝，所以 `python -m pip` 那种只影响手写的规则。规格说名单"不怕前面的选项把它吃掉"，对 `--` 不成立。

另外：`python -m pip -- list --index-url=…` 在修订 50 上也由点名 `list` 的 `python` 规则放行（修订 49 是灰色），但真实的 pip 不用写在这个 `--` 之后的选项（实测，没有请求到监听），npm 也一样（实测），所以不算发现。

### R50-4（低到中，要使用者的规则）：同一类别的入口

| 命令行 | 规则 | 两棵树 | 真实程序 |
|---|---|---|---|
| `RUSTUP_TOOLCHAIN=<绝对路径>/tc cargo metadata` | 点名 `tree`、`metadata` 的 `cargo` | 放行 | rustup 运行了 `tc\bin\cargo.exe`（换成 `cmd.exe` 的副本，打印了它的标题，实测）。相对路径 `./tc` 被 rustup 拒绝（实测） |
| `RUSTFLAGS=-Zcodegen-backend=./x.dll RUSTC_BOOTSTRAP=1 cargo tree` | 同上 | 放行 | 子代理量的：rustc 去加载了那个库 |
| `RUSTUP_HOME=./rh cargo tree` | 同上 | 放行 | 子代理量的：rustup 读了这个变量 |
| `npm view lodash name --scope -lC ./web` | 点名 `view`、`ls` 的 `npm` | 放行 | npm 去问了 `web/.npmrc` 里的地址（实测） |
| `npm ls --tag -gC ../other` | 同上 | 放行 | 子代理量的：列出了另一个目录 |
| `pip list -ei <网址>` | 点名 `list` 的 `pip` | 放行 | 子代理量的：pip 把 `-ei` 读成 `-e -i`；网络这一面没有量 |
| `uv tree -i <网址>`、`uv sync --trusted-host h` | 点名 `tree`、`sync` 的 `uv` | 放行 | `uv tree --help` 有 `-i, --index-url`（实测）；`--trusted-host` 不在帮助里，但 uv 接受它（实测：报的是找不到 `pyproject.toml`，不是不认识的参数） |

### R50-6（低，修订 50 带来的）：`GIT_CONFIG`

设了 `GIT_CONFIG` 时，`git config` 只读那个文件，并把它的范围报成 `command`。修订 50 把 `command` 范围算进来。`doctor_r.py`：全局配置为空，`GIT_CONFIG` 指向一个写着 `explicit` 的文件：`doctor` 报通过；同样的环境下 `cd x && git status` 运行了 `config` 点名的程序（git 判断仓库时不看 `GIT_CONFIG`）。修订 49 在这里是警告。子代理另量到反过来的误报（`GIT_CONFIG` 指向没有这一项的文件、全局是 `explicit`），新旧都有。这个变量很少有人设。

### R50-7（信息）：家目录那一次问不出 git 实际用的值

git 判断要不要用一个"长得像仓库"的目录时，读的是受保护的配置，那里不认 `gitdir:`、`onbranch:` 条件引入。`doctor_r.py`：
- 全局写 `explicit`，再用 `includeIf "gitdir:<家目录>/"` 引入 `all`：`doctor` 警告（家目录里是 `all`）；而家目录里、家目录外的两个目录 git 都拒绝了。误报。
- 只用 `includeIf "gitdir:<家目录>/"` 引入 `explicit`：家目录里 `git config` 说 `explicit`，但家目录里的那个目录 git 照样用了，程序运行了。`doctor` 警告，结论对，但靠的是"仓库之外"那一次。

所以只问"仓库之外"那一次就和 git 一致（子代理在它量过的情形里都一致），家目录那一次只会多出误报。修订 50 记录第 3 节说"家目录之下的项目会用到关掉的值"，不成立。子代理另量到：使用者的环境里已经设了 `GIT_DIR` 时，两处都通过它读到仓库的配置，`doctor` 报通过而 git 照样用那个目录；新旧相同。

### R50-8（低，修订 50 带来的）：判决相同的测试重复列机器

`_once_per_test` 现在按"判决加决定判决的规则"合并，所有调用方都这样。`test-expect`、`test-expect-looser` 和提议测试的 `tests-fail` 的信息里并不写已有的规则名，于是两台机器判决相同、只是规则不同时，信息一字不差地列两遍，只差 `on windows` / `on posix`（`check_r.py`：策略里 `ask-zz-w` 只在 Windows、`ask-zz-p` 只在 POSIX，提议的测试 `zz first` 期望 deny：修订 50 四行，修订 49 两行、不写机器）。规格修订 46 说这两种警告"两台假机器判决相同时不写机器"。

### R50-9（低，以前就有）：`shadowed` 点名另一个命令的规则

修订 50 的新文字只在一条更严的规则都没有时才用。有规则、但它决定的是同一行里另一个命令时，照旧说"被 X 盖住，要放宽它只能自己编辑文件"（`check_r.py`：`allow-head` 的测试是 `head a.txt && wget …` 一类，策略里有 `ask-wget`：信息说 `allow-head` 被 `ask-wget` 盖住，新旧相同）。`ask-wget` 决定的是 `wget`，和 `head` 无关。

### R50-10（低，以前就有）：`_after_module` 认不出的选项

`python --check-hash-based-pycs default -m pip …`：这个长选项带一个值，`_after_module` 遇到 `default` 就放弃，退回只传位置参数的旧读法，子命令读成 `default`；`… -m pip index versions x` 因此不是污染来源，`install` 丢了联网和写标记（子代理量的，Python 接受这个选项）。行是灰色。

### R50-11（低）：存活的变异与没测的写法

- 编译检查与 `doctor` 那边的子代理做了 36 个变异，25 个抓到，11 个存活。它判为真缺口的：`_ask_git` 退回用 `shutil.which` 找 git（R49-10 的那条路没有测试钉住）；不把使用者的环境传给 git；保留 PATH 里的相对项；按制表符也拆输出；分组的键只按第一条规则；任何测试是灰色就走新的 `shadowed` 文字。另有一个"抓到"只因为这台机器的 PATH 以 `;` 结尾，换一台机器就抓不到。
- 我重做了其中两个（`mut_r.py`，副本带 `policies`，没改过的副本 453 passed）：`_ask_git` 用 `shutil.which("git")`、按制表符也拆输出，修订 49、50 两个测试文件都是 453 passed，存活。
- 归一化层那边：`test_short_options_are_compared_as_written` 三行里两行、`--isolated` 那三行，不靠 `_written_options` 也会通过；没有测试覆盖"`--` 被当成值"、合写的短选项、`--check-hash-based-pycs`、用 `export` 或 `$env:` 设的 `GIT_REDIRECT_*`。

### R50-12（信息）：文字

- 规格修订 50 那段说 `env 名字=值` "本来就不由规则放行"：代码处理了它，是拒绝（更严，说法不准）。
- `docs/policy-nl.md` 说"`python -m pip …` 和 `pip …` 一样判"：`--check-hash-based-pycs` 那种不成立；点名 `pip` 的规则也匹配不上 `python -m pip`（程序是 `python`）。`shadowed` 的新文字没有写进用法文档。
- 修订 50 记录第 3 节"家目录之下的项目会用到关掉的值"（见 R50-7）。
- `_on_path`：带引号的 PATH 项 cmd 找得到、`doctor` 找不到（新旧相同）；`\Windows\System32` 这种不带盘符的根路径在 Python 3.12 上算绝对路径，按当前盘解析（子代理量的）。
- `docker -- -H tcp://x images` 读成子命令 `-H`，docker 实际忽略这个 `-H`（子代理量的），无害。

## 3. 核对过、是对的

- **记录里的数字**：新测试 157 条，在 `208aacb` 上 105 条失败、52 条通过；变异 49 个；网格 34467 条、相同 32491 条、默认判决的各项变化数；评测差异 0；基准 50 行相同；全量 31932 通过、170 跳过、合计 32102，与收集到的相同；开始和结束的哈希相同。
- **`GIT_REDIRECT_*` 写在命令前缀里**（`cases_r1.json` 与子代理的用例）：大小写、`~`、`$HOME`、`${HOME}`、加引号的 `'~/.bashrc'`、`C:\…`、`/c/…`、UNC、`cd` 之后的相对路径、写两次、`+=`；经过 `env`、`command`、`exec`、`time`、`nice`、`nohup`、`timeout`、`xargs`、`find -exec`、子 shell、`bash -c`、`eval`：受保护的目标都拒绝。git 按 shell 的当前目录解析相对路径，`-C` 也一样（子代理量的）。
- **`GIT_TEST_FSMONITOR`** 在每种写法下都是灰色带 `exec`；名单外的 `GIT_SSL_NO_VERIFY` 经过 `command`、`time`、`nice`、`exec`、`xargs` 都灰色；`git.exe`、`/usr/bin/git` 也一样。
- **有意放开的那几类**：uv、cargo 不接受缩写（子代理另量了 `--pyth`、`--manif`、`--conf`）；`conda list -c` 是 `--canonical`；pip 不接受写在子命令之后的 `--python`；`docker -- images` 运行 `images`。
- **污染来源**：修订 50 的改动只加来源，不减。
- **`doctor`**：`GIT_CEILING_DIRECTORIES` 在临时目录位于家目录仓库里、经过联接点、8.3 短名、大小写不同、结尾带分隔符、正斜杠、UNC 时都挡住了向上找；`-z` 的空值、没有值、最后一个为准、`GIT_CONFIG_COUNT`、`include.path` 带 `~`、`hasconfig:` 都和 git 一致（子代理量的）。`Explicit` 报警告，git 确实报错退出。
- **编译检查**：带 `subcommand` 的 `rsync` 规则被拒绝；已有测试在两台机器上被不同的规则变严时两台都列出；`check()` 没有新的未捕获错误。
- 30000 次随机的 `classify` 没有内部错误（子代理）。
- 仓库没有改动：做完时 `git status --short` 是空的，HEAD 是 `81a5f6f`。

## 4. 建议

按顺序，都先改规格：

1. **O-9 要使用者先定**（见第 5 节），它比修订 50 的任何一条都要紧。
2. **R50-1**：用 `export`、`declare -x`、`set -a` 设的 `GIT_REDIRECT_*` 也按读写的路径记（和前缀一样拒绝）；PowerShell 的 `Set-Item Env:`、`New-Item Env:`、`Set-Content Env:` 和 `cmd /c set` 设的 `GIT_*` 不送审。把规格和用法文档那句话改准。
3. **R50-2**：和 O-9 一起定（第 5 节）。
4. **R50-5**：`_run_version` 和 `_ask_git` 运行程序时，工作目录用一个空目录，子进程的环境里也设 `NoDefaultCurrentDirectoryInExePath`。
5. **R50-6、R50-7**：`doctor` 只在"仓库之外"问一次；子进程的环境里去掉 `GIT_CONFIG`、`GIT_DIR`、`GIT_WORK_TREE`。
6. **R50-3、R50-4**：
   - pip、podman 遇到紧跟在带值选项后面的 `--` 时不停，接着比后面的词。
   - npm 单横线的词各个字母是已知短选项时，按短选项逐个比（`-lC` 里的 `-C`）。
   - uv 的名单加 `-i`、`--trusted-host`。
   - `RUSTUP_TOOLCHAIN`、`RUSTUP_HOME`、`RUSTFLAGS`、`CARGO_ENCODED_RUSTFLAGS`、`RUSTC_BOOTSTRAP` 进代码变量的名单。
7. **R50-8**：按规则分组只用于点名规则的信息（已有测试的 `tests-fail`），`test-expect`、`test-expect-looser`、提议测试的 `tests-fail` 照修订 49 只按判决合并；或者在信息里写出规则。
8. **R50-9**：`shadowed` 只点名决定了这条规则所匹配的那个动作的规则；都不是时用修订 50 的新文字。
9. **R50-10 到 R50-12**：`_after_module` 认 Python 带值的长选项；补测试（第 2 节 R50-11 列的写法和存活的变异）；改文字。

## 5. O-9、R50-2 要定的设计

两条是同一个问题的两面：命令前缀里的环境变量，被放行的程序会读它的值（当选项、当文件名、当输出的一部分），而判决只看名单里写了的变量。

- **A. 按名字补**：`GREP_OPTIONS` 进代码变量（或"改选项的变量"）的名单；git 无害名单里的变量、`TIME_STYLE`、`LS_COLORS` 的值带展开时灰色。代价最小，但和修订 49 之前的 git 环境变量一样是一处一处补。
- **B. 规则放行的只读命令前面，值里带展开（`$X`、`$(…)`、`` `…` ``）的任何环境变量都让动作灰色**，另外 `GREP_OPTIONS` 一类"整段当选项"的变量按名字灰色。理由和 `echo "$X"` 是灰色一样：值会被打印。代价：`FOO=$BAR git status` 一类无害写法要问；要先量语料和评测集里有多少。
- **C. 把"程序会读的环境变量"做成每个程序的名单**（grep、ls、git、less……），名单外的前缀一律灰色，像修订 50 对 git 的做法。最彻底，代价最大（日常的 `LANG=C`、`TZ=UTC`、`NO_COLOR=1` 都要进名单）。

我的建议是 A 加 B：O-9 按名字马上堵（它不需要任何前提，是高危）；值里带展开的前缀统一判灰色，先量一下代价再定。
