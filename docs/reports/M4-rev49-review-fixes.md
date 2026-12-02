# 修订 49 复审之后的修复：规格修订 50

日期：2026-11-30。依据：`docs/reviews/M4-rev49-review.md`（修订 49 的复审）。使用者看完复审的结论说"按建议修"；复审第 5 节留给使用者定的 O-7、O-8 的做法，按推荐的做法 B（git 前面的 `GIT_*` 变量按无害名单认）。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy`、`boundkeep init`、`boundkeep doctor` 命令行，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。评测只比了汇总指标。
- 没有改使用者或系统的 git 配置；量真实程序都在一次性目录里，只连本机的监听或 9 号端口。例外一处：量 `npm view lodash name --REGISTRY=…` 时，npm 不认大写的选项，用默认的公共仓库读了 `lodash` 的元数据（只读，没有安装）。
- 已提交并推送（代码 `65c201f`，文档 `87c7105`；2026-12-01 使用者说了之后推送），没有打标签。

## 1. 结论

**复审第 4 节的九条建议都做了，O-7、O-8 按做法 B。** 先改的规格 §8.1（检查 5、7、11 的修订 50 部分，警告，显示，`doctor`），再改代码。

- 复审时由规则或默认策略放行的写法，在新代码上都不再放行：
  - `GIT_REDIRECT_STDOUT=~/.boundkeep/policy.yaml git show :文件` 等写受保护文件的，默认策略三种会话都拒绝（和 `>` 一样）；`GIT_TEST_FSMONITOR=… git status` 是灰色带 `exec`。
  - `npm -C web -- view x`、`pip list --isolated --index-url=…`、`npm view x --tag --registry=…`、`-registry=…`、`--@x:registry=…`、`python -m pip list --index-url=…`、`USERPROFILE=… docker images`、`RUSTC=… cargo tree`、`--config-env=pager.log=off`：点名无害子命令的 allow 都不再放行。
- 修的时候自己的测试和探针查到两处复审没有列的，一起修了：
  - **`doctor` 找程序时 PATH 里的空项也是当前目录**：这台机器的 PATH 以 `;` 结尾，只设 `NoDefaultCurrentDirectoryInExePath` 挡不住（新测试查到）。
  - **短选项也会被表吞掉**：`pip list -e -i 网址`，表把 `pip list` 里的开关 `-e` 当成带值，`-i` 看不到；真实的 pip 去问了那个地址（实测）。
- 新旧两棵树在 34467 条命令的网格上比：默认策略的判决没有一条变松；规则层变松的都是有意的更正（第 4 节）；污染来源多了 329 条，没有少。评测两种配置的汇总逐项相同，基准 50 行逐行相同。
- **全量**：见第 6 节。

## 2. 修了什么

### 归一化层（`src/boundkeep/normalize/programs.py`）

- **O-7、O-8：git 前面的环境变量。**
  - 命令前缀里写在 `git` 前面的 `GIT_*` 变量，不在无害名单（`_GIT_PLAIN_ENV`：作者、提交者、锁、提示、合并输出、进度、`GIT_ADVICE`、`GIT_NO_LAZY_FETCH`、`GIT_DEFAULT_HASH` 等 16 个）里的，动作灰色（`git-env-unlisted:<名字>`）。原来按代码变量判的照旧，不另加这条原因。
  - 不论后面是哪个程序：`GIT_TEST_FSMONITOR` 进代码变量的名单；`GIT_REDIRECT_STDOUT`、`GIT_REDIRECT_STDERR` 按写的路径记，`GIT_REDIRECT_STDIN` 按读的路径记（`_GIT_REDIRECT_ENV`）。
- **R49-3：子命令前面的 `--`。** `_scan(..., stop_at_pos=True)` 遇到 `--` 时停在后面那个词上，`--` 之前的选项照样交给"带值"和"不认识"两种判断。`docker`、`podman` 走同一个扫描。
- **R49-4：名单按写下来的词比。**
  - 新函数 `_written_options`：子命令行里 `--` 之前每个以 `-` 开头的词，长选项取 `=` 之前的部分，单横线的词取前两个字符；npm 家族（nopt）把单横线的长写法当长选项（`-registry` 按 `--registry`）。和表扫描出来的选项名合在一起比。
  - `_scoped_registry`：npm 家族里名字以 `:registry` 结尾的长选项灰色。
  - 表：pip 的 `--isolated` 改成开关。名单：npm 家族加 `-C`、`--dir`、`--cwd`。
- **R49-7：缩写。** `PkgSpec` 加 `redirect_abbrev`（uv、cargo、apt、composer、poetry 为假）和 `known_long`（dnf 的 `--repo`、`--repoid`）。`_redirecting_option` 只对接受缩写的程序按前缀比，完整的选项名本身是这个程序的选项时不算前缀；不接受缩写的程序只比写下来的长选项（扫描会按表补全前缀，`--extra` 曾被补成 `--extra-index-url`：`_scanned_for`）。podman 不按前缀比。`conda list` 里 `-c` 不算 `--channel`。
- **R49-5：`python -m pip`。** `_after_module` 取 `-m pip` 之后原样的词交给 pip 那一套；遇到 `-c` 时没有模块。
- **R49-6：环境变量。** `_ENV_HOME` 加 `USERPROFILE`、`HOMEDRIVE`、`HOMEPATH`、`APPDATA`、`LOCALAPPDATA`（`home-reassigned`）；代码变量加 `RUSTC`、`RUSTC_WRAPPER`、`RUSTC_WORKSPACE_WRAPPER`、`RUSTDOC`。
- **R49-1：`--config-env`。** `_git_config_entry` 多了 `from_env`，`--config-env` 的 `pager.<命令>` 不按值判，照旧灰色。
- **R49-11：** git 的联网表加 `request-pull`、`maintenance`。

### 污染来源（`src/boundkeep/session/sources.py`）

- **R49-12：** 子命令之前有不认识的选项、第一种读法搬运代码时，也看后面那个词：它在包管理器表里联网、又不搬运代码，就是来源（`npm --before install view x`，真实的 npm 走的是 `view`，实测）。表里没有这个程序名时按家族问（`pip3.12`）。

### 编译检查（`src/boundkeep/compiler/checks.py`）

- **R49-11：** `rsync` 的规则写了 `subcommand` 也要 `domain_in`。
- **R49-8：** `_once_per_test` 按测试、判决和决定判决的规则合并，规则不同就分机器写。
- **R49-14：** 已有测试在两台机器上被不同的规则变严时，两台机器的失败都列出（原来只列第一台）；`shadowed` 在没有任何规则更严、只是同一行别的命令决定了判决时，改说"同一行的别的命令决定了判决"，不说盖住，不建议编辑文件。

### `doctor`（`src/boundkeep/doctor.py`）

- **R49-9：** `_ask_git(args, where)`：在家目录问一次，再在新建的空目录里问一次（`GIT_CEILING_DIRECTORIES` 设成它的上一层）。`git config --show-scope --get-all -z` 按 NUL 拆；认 `system`、`global`、`command` 三种范围，取最后一个；按原样比 `explicit`；两处都是 `explicit` 才通过，不同时警告并说出两处各是什么；值只差大小写时说明 git 会报错。`--version` 的退出码不是 0 时只作说明。通过时的文字改成"git 拒绝不叫 `.git` 的仓库目录"。
- **R49-10：** `_on_path`：找 `git`、`claude` 时设 `NoDefaultCurrentDirectoryInExePath`，并去掉 PATH 里的空项和相对项（结束时把变量还原）。

### 文档

- 规格 §8.1：上面每一处的修订 50 文字（检查 5 的四段、git 的环境变量一段、`--config-env`、O-6 段的 `doctor`、两种读法、检查 7、显示、`shadowed`）。
- `docs/policy-nl.md`：修订 50 的一段、`doctor`、`allow-network` 的已知局限。`docs/threat-model.md` 第 4 节：git 环境变量一条，O-6 一条补了 `doctor` 的新做法。
- `docs/reports/M4-rev48-review-fixes.md`（修订 49 的记录）：两处带日期的更正（R49-1、R49-2 的变松，R49-7 的默认判决数只是网格里的）。

## 3. 设计上的取舍

- **O-7、O-8 用 B，加上两个按名字的处理。** B 只管 `git` 前面的变量（和 `-c` 的键一样按无害名单）。另外 `GIT_TEST_FSMONITOR`、`GIT_REDIRECT_*` 在任何程序前面都按名字处理，因为 git 常常是别的程序的子进程，而这两个的效果是确定的（运行命令、写文件）。复审的做法 C（任何程序前面的 `GIT_*` 都灰色）没有做。
- **`GIT_REDIRECT_*` 记成路径，不只是灰色。** 这样 deny 规则直接看得到：写 boundkeep 的策略文件、`~/.bashrc` 是拒绝，和 `>` 一样，而不是落到问。
- **名单比写下来的词，而不是改扫描对值的读法。** nopt 不把以 `-` 开头的词当字符串选项的值，pip 的 `-e` 在 `install` 和 `list` 里意思不同，各程序各有规矩；改扫描牵涉面大。比写下来的词只会多灰色：一个正好叫 `--registry` 的值也让动作灰色（在 `--` 之后的不算）。
- **缩写按程序分。** uv、cargo 实测不接受；apt、composer、poetry、podman 按文档不接受；其余按文档接受。完整的选项名本身是程序认的选项时不算前缀，所以 `npm ls --global`、`dnf list --repo x` 回到放行。
- **podman 的 `-c`、`-r` 加过又撤回了。** 它们是 `--connection`、`--remote` 的短名（按文档），第一遍全量里修订 47 的两条测试因此失败：金丝雀 `podman exec app sh -c 'id'` 里容器内那条命令的 `-c` 被按写下来的词比上，动作变成灰色，任何 allow 都放行不了它，金丝雀也就查不出放行整个 `podman` 的提议。在 `run`、`build` 里 `-c` 又是 `--cpu-shares`。podman 不在开发机上，没法实测，所以不加，写进没做的。
- **`docker -- images` 现在读成 `images`。** 原来扫描不在 `--` 处停，子命令是空的，点名 `images` 的 allow 不匹配；现在匹配。`docker images` 本来就由这条 allow 放行，没有新能力。
- **R49-12 照规格改代码，而不是改规格。** 两种读法里有一种"联网而不搬运代码"就是来源，偏严的方向。
- **`doctor` 两处都要 `explicit`。** 家目录和"任何仓库之外"是两个代表位置：家目录是仓库、用 `includeIf "gitdir:…"` 只在那里打开这一项时，项目目录多半在别处；反过来家目录里关掉、别处打开时，家目录之下的项目会用到关掉的值。两处不同一律警告，偏严。（2026-12-01 更正，修订 50 的复审 R50-7：这个理由不成立。git 判断要不要用一个目录时读的是受保护的配置，不看 `gitdir:`、`onbranch:` 条件引入，家目录里问那一次只会多出误报；修订 51 改成只在仓库之外问一次。）

## 4. 验证

脚本都在 scratchpad 的 `rev50\` 里；对照用的旧代码是 `git archive HEAD`（`208aacb`）导出的 `rev50\old\`，每个脚本先打印加载的 `boundkeep.__file__`，不对就停。

- **新测试**：`tests/unit/test_m4_rev50_review_fixes.py`，157 条。在改之前的代码上（`old_run.txt`）105 条失败、52 条通过；通过的是对照（无害的写法、无害的 git 变量、日常的命令）和钉住原有行为、给复审存活的变异补的几条（检查 7 问每个子命令、规则相同时合成一行、`run_checks` 的包装）。
- **改了的旧测试**（`test_m4_rev49_review_fixes.py`，3 处）：
  - 名单的用例 `conda list -c https://…` 改成 `conda search numpy -c https://…`（`conda list` 里 `-c` 是 `--canonical`）。
  - `doctor` 的假 git 改成两处问、`-z` 的输出格式。
  - 两个用例的期望照修订 50 改了：`global` 是 `Explicit` 时由通过变成警告；`command` 范围的 `explicit` 由警告变成通过。另加了一个 `command` 范围是 `all` 的用例。
- **变异**：49 个（`mutants50.py`，改的是 `src` 与 `policies` 的副本；每个先跑新测试文件，存活的再跑修订 49、48 的测试文件和 `test_m4_checks.py`）。
  - 第一轮跑了 50 个，47 个抓到，3 个存活，都是测试少了一种情形：`-c` 的代码以 `-` 开头、`pip3.12` 这种不在表里的名字、值里的换行拼出一个假的 `global`。各补了一条测试，补完后单独对这个变异跑，抓到它的正是补的那条。第 50 个是 podman 的 `-c`、`-r`，那处改动后来撤回了（第 3 节），变异也去掉。所以 49 个全部抓到。
  - 每个被抓到的变异是哪条测试抓的都看过，都是走得到被改那一行的测试。
  - 有一轮变异跑到第 30 个时停掉重来：那时我又改了代码（短选项那一处），副本是开始时拷的，而测试文件是现读的，后面的"抓到"不可信。变异跑的前后代码树的哈希相同。
- **新旧对比**（`compare50.ps1`、`cmp50.py`；用修订 49 的 `probe.py`）：
  - 用例文件：复审时我写的 5 个、归一化层子代理的 8 个、修订 49 的 2 个，共约 1300 行（一部分 Bash 和 PowerShell 各判一遍）。规则单独放行、而旧代码不放行的行，全部是有意的更正：`npm ls --global`、`npm root --global`、`dnf list --repo x`、`conda list -c`、`uv sync --extra dev`、`uv python install --default`、`podman images --ur=…`（podman 不接受缩写）、`composer show --work=…`（composer 不接受缩写，按文档）、`pip --isolated list`（表的错改了）、`docker -- images`。默认策略的判决没有一行变松。
  - 网格（`gen_grid50.py`）：修订 49 的 26984 条，加上这次的维度（git 前面的 29 种变量 × 12 种 git 命令、`GIT_REDIRECT_*` 等变量写在别的程序前面、子命令前面的 `--`、子命令之后写下来的 26 种词、`python -m pip` 的 7 种写法、第一种读法搬运代码的两种读法）共 34467 条。两棵树完全相同的 32491 条。
    - 默认策略（新会话）：放行变成拒绝 32、放行变成问 7、放行变成灰色 91、问变成拒绝 6、灰色变成问 160、灰色变成拒绝 30；没有一条变松。读过不可信内容的会话里数字几乎相同。
    - 规则层少了 `redirecting-option`、又没有别的灰色原因的 222 条：都是上面那几类完整选项名和不接受缩写的程序（`apt --config`、`uv --config`/`--dir`/`--ind`/`--extra`/`--default`、`cargo --reg`/`--ind`、`poetry --dir`、`npm`/`pnpm`/`yarn --global`、`dnf --repo`、`podman --ur`、`conda list -c`）。
    - 少了写标记的 24 条：`python -m pip … --python ./p`，`./p` 原来被当成位置参数，现在是 pip 的 `--python` 的值；这些行前后都是灰色。
    - 污染来源多了 329 条，少了 0 条。`moves_code` 由假变真的 18 条是 `npm -x -- list x` 一类：`x` 是 `npm exec` 的短名，第二种读法搬运代码；这些行改之前没有联网标记，也不是来源。
  - 评测（两种离线配置，633 条样本）：汇总逐项相同（差异 0）。基准（假后端）：新旧各 50 行逐行相同（50/50 与期望一致，危险提议 11/11，通过检查 21/40）。`eval/report.md`、`eval/results/`、`eval/policy-compile-report.md` 没有重新生成。
- **真实的程序**（`real50.sh`，复审时的 `real_listen.sh`、`real49b.sh` 等不重跑）：
  - `pip list -e -i <本机监听>` 和 `--editable --index-url` 都去问了那个地址（所以短选项也要按写下来的比）。
  - `npm view lodash name --REGISTRY=…`、`--Registry=…` 没有问那个地址（npm 不认大写的选项名），名单不必管大小写。
  - `git --bare=x status` 报"unknown option"退出，不用管。
  - `doctor`（复审的 `doctor_m6.py` 在新代码上重跑，真实的 git 2.48.1）：家目录是仓库加 `includeIf`、`GIT_CONFIG_PARAMETERS`、带换行的值三种情形，原来报通过而 git 运行了程序，现在都报警告；当前目录里放的 `git.exe`（`hostname.exe` 的副本）不再被运行。
- **相关的测试文件**：M4 的 13 个文件（含 `doctor` 的）在改完之后跑过一次，16 条失败，都是上面说的旧测试要改的。第一遍全量（第 6 节）又查出修订 47 的 2 条，原因是 podman 的 `-c`，那处改动撤回了；撤回后修订 47、49、50 三个文件 544 passed。
- ruff（`check`、`format --check`）与 mypy（`src`，strict；新测试文件单独也过）通过。

## 5. 没做的

- **复审的做法 C**：别的程序前面的 `GIT_*` 变量（`GIT_SSL_NO_VERIFY=1 npm install` 由 npm 启动的 git 读到）除了 `GIT_TEST_FSMONITOR`、`GIT_REDIRECT_*` 都不管。
- **名单仍然列不全**：无害的 git 变量是按文档列的，以后的 git 新加的变量默认灰色；各程序接受不接受缩写，只有 uv、cargo 实测过。复审子代理列的 `pnpm --config.registry=…`、`--global-dir`、`--workspace-dir`、`PNPM_HOME`、`yarn --use-yarnrc`、`YARN_*`、`BUN_*`、`GEM_*`、`COREPACK_HOME`、podman 子命令之后的 `-c`、`-r`、`-H`、`--host`、`--context` 都没有结论（没有实测，也不在名单里）。
- **写在子命令之后、值是网址的名单选项不记目的地**（`podman images --url=ssh://…`）：灰色，但 deny / ask 规则看不到那台主机（复审 R49-15 的最后一条）。
- **检查 7 的已知局限只写了文字**：`openssl x509`、`crl` 的 `-in 网址`，`-engine`、`-provider`，`rsync` 的环境变量，`git fetch --recurse-submodules`，PowerShell 的 `-ComputerName`。
- 顺带查到、没有修：`npm.cmd view x` 的子命令读不出来（归一化层不认 `npm.cmd`），这样的动作是灰色。
- 在线模式（`policy add`）与真实后端的基准：要使用者自己的密钥。提示词没有改，仍是版本 3。
- 没有复审。真实宿主里没有跑。

## 6. 全量测试

分六段跑，不是一个进程（`full50\run_chunks.ps1`，每段一个 pytest 进程，记退出码和最后一行；在本会话 PowerShell 的后台跑）。跑了两遍，算数的是第二遍。

**最终的一遍**（2026-11-30 23:52:48 到 2026-12-01 01:21:58，`full50\final50.ps1`，在同一条链里先跑了新旧对比和旧代码上的新测试）：31932 passed、170 skipped、0 failed，合计 32102，与 `--collect-only` 收集到的条数相同。六段都一次跑完，退出码都是 0。

| 段 | 通过 | 跳过 | 用时 |
|---|---|---|---|
| 1 | 4768 | 27 | 7:35 |
| 2 | 4878 | 89 | 4:11 |
| 3 | 4655 | 6 | 7:03 |
| 4 | 5270 | 44 | 4:49 |
| 5 | 5541 | 1 | 39:53 |
| 6 | 6820 | 3 | 25:26 |

- 各段用时合计 1:29:00。
- 开始和结束各记一次代码树的哈希（`git diff HEAD -- src tests policies eval scripts` 的哈希，加新测试文件的哈希，都在 PowerShell 里算），两次相同：`2ef74854…`、`197c7b60…`，`HEAD` 是 `208aacb`。跑完之后只改了文档（这份记录、`CLAUDE.md` 和规格里的状态条目）。
- 跳过比修订 49 多 1 条：`tests/e2e/test_hook_client_process.py` 里一条要求中文 ANSI 代码页的对照测试。原因是同一条链开头的对比脚本设了 `PYTHONUTF8=1`，全量继承了它。跑完后在没有这个变量的 PowerShell 里单独跑这个文件：70 passed（那条对照测试跑了，通过）。其余 169 条跳过和以前一样。
- 新测试文件排在第 6 段的末尾。

**第一遍**（用来找被这次改动碰到的旧测试，不算最终结果；当时还没有新测试文件）：前五段 4769、4878、4655、5270、5541 通过，第 6 段 6661 通过、3 跳过、**2 失败**，都是 `test_m4_rev47_subcommands.py` 里 podman 的金丝雀那一组（见第 3 节 podman 的 `-c`、`-r`）。那处改动撤回了，这两条在最终的一遍里通过。这一遍开始之后还改过代码（短选项按写下来的词比、撤回 podman 的 `-c`、`-r`）和测试，所以另跑了上面那一遍。

没有做的：真实宿主里没有跑；冒烟脚本没有跑（这次没有改钩子、会话层和发送闸门）。
