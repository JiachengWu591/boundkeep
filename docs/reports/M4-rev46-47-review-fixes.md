# 修订 46、47 复审之后的修复：规格修订 48

日期：2026-11-29。依据：`docs/reviews/M4-rev46-47-review.md`（修订 46、47 的复审）。使用者看完复审的结论说"按建议修"，其中 R47-1、R47-2 用复审第 5 节的修法 A（改归一化层）。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy` 或 `boundkeep init`，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。评测只看了汇总指标。
- 使用者说"分两次提交"之后才提交（代码在 `0aa5efe`，这份记录、复审报告和规格在其后一个提交 `3a68f31`），说"推送"之后才推送；没有打标签。

## 1. 结论

**复审的中危 3 条、低危 5 条都改了代码，范围之外的 O-4 也改了；O-5 没有修，写进了已知局限。** 先改的规格 §8.1（检查 5、7、11，警告，显示），再改归一化层、`session/sources.py` 和 `compiler/checks.py`。

复审时由规则放行的那些命令，在新代码上重跑同样的脚本，都不再放行（第 4 节）。评测集上没有一条判决因此改变。

## 2. 修了什么

| 编号 | 怎么改的 | 位置 |
|---|---|---|
| R47-1（中） | `docker`、`podman`（连同 `compose`、`buildx` 这类组名之后的一层）和每个包管理器：子命令之前出现选项表里没有、又不带 `=值` 的选项时，动作是灰色（`unknown-option-before-subcommand:<选项>`），并且两种读法的标记都算（那个词是子命令，或者它是选项的值、后面的词才是）。几个到处都不带值的选项除外（`-h`、`-V`、`-v`、`-q`、`-y` 和它们的长写法；`docker` 的 `-D`） | `programs._scan`（记下不认识的选项）、`_unknown_before_subcommand`、`_h_pkg`、`_h_docker` |
| R47-2（中） | `git -c`、`--config-env`、`clone -c` 的键分三类：会点名程序的带 `exec` 并判灰色（原名单加上 24 种"节.名.键"的形状和 10 个键）；一份无害的名单不变；其余一律灰色（`git-config-unlisted:<键>`）。`git -C`、`--git-dir`、`--work-tree` 判灰色（`git-other-repository`）。`git grep -O`（各种紧贴的写法）带 `exec`、灰色。会运行命令的长选项的任何前缀（`--` 加至少两个字符）按那个选项判 | `programs._git_config_entry`、`_git_config_runs`、`_abbreviates`、`_h_git` |
| R47-3（低） | 归一化层的名单补上近亲：`docker` / `podman` 的 `restart`、`deploy`，按组判的 `service update`、`plugin install`；`podman` 的 `unshare`、`play`，组名加 `pod`、`kube`、`healthcheck`；`dnf` / `yum` 的 16 个别名与近义子命令；`apt` 家族的 `satisfy`、`build-dep`、`dselect-upgrade`、`safe-upgrade`，带 `-b` 的 `source`；`brew` 的 9 个。检查 5 的表取自这些名单，跟着变 | `programs._PKG`、`_DOCKER_EXEC`、`_DOCKER_GROUP_EXEC`、`_PODMAN_EXEC`、`EXEC_SUBCOMMANDS` |
| R47-4（低） | `brew bundle` 和这次新带上联网的子命令算搬运代码，不算读远端内容。子命令之前有不认识的选项时，按后面那个词判 | `sources._MOVES_CODE`、`_next_word_after_subcommand` |
| O-4（低，范围之外） | 检查 7 也看子命令：allow 写了 `subcommand` 时，表里的联网子命令或者"程序 子命令"那一行带 `network_egress` 都算联网；不写 `subcommand` 而程序在联网子命令表里也算。构建与包管理工具除外 | `checks._network_by_subcommand`、`programs.NETWORK_SUBCOMMANDS` |
| R46-1（中） | 配套规则的核对改在两个每次随机生成的主目录（一个 Windows 式、一个 POSIX 式）下各加载一遍，两遍都满足才算。提议写不出那两个主目录，所以写死主目录的 glob 和 `~` 的 glob 不再相同 | `checks._unguessable_homes`、`_companions`、`check` |
| R46-2（低） | `companion` 的注明挪到再判之后；再判拒绝的 allow 不注明。再判的拒绝信息不再建议"加一条规则"，改说配套规则要照抄 allow 的条件 | `checks._companion_notes`、`_after_untrusted`、`Report.companion_failed` |
| R46-3（低） | 配套规则把两个平台都列出来，等于不写 `platform` | `checks._companion_gap` |
| R46-4（低） | 配套规则在自己命中的测试上全部被别的规则盖住时，照常报 `shadowed`；部分被盖住、`no-change` 仍然不报 | `checks._rule_coverage` |
| R46-5（信息） | `test-expect`、`test-expect-looser` 显示前五条测试的所有行，"more" 数剩下的测试 | `checks._first_tests`（代替 `_more_tests`） |
| R47-5（信息） | 整个程序被拒绝时，信息里说明：不写 `subcommand` 的规则放行所有子命令，不管写了哪些 flags；不带子命令的写法（`docker --version`）提议放行不了 | `checks._runs_code_by_subcommand` |
| R47-7、R47-8（信息） | 规格与用法文档：已知局限补上同名的子命令（`create`、`update`、`install`）和程序名本身带 `exec` 的包管理器；`allow-after-untrusted` 一行按代码重写；标题、联网检查、`shadowed`、`companion` 各处 | 文档 |
| R46-6、R47-6（信息） | 没有改代码。R47-6 说新的属性测试拿归一化层自己的标记当标准：这次的测试改用复审里的具体命令当固定的反例（第 4 节） | 测试 |
| O-5（低，范围之外） | 没有修，见第 5 节 | 文档 |

另外两处是做的时候发现的：

- `docker manifest inspect|create|push` 原来不带联网标记（`manifest` 是组名，表里的 `manifest` 永远对不上）。新加的"联网表里的每一项归一化层都判联网"的测试抓到的，补上了。
- 给几个常见的全局选项补了登记，免得常见写法被新规则判成灰色：`pnpm --filter`、`-F`，`npm --recursive`、`--workspaces`、`--if-present`，`cargo --locked`、`--offline`、`--frozen`、`--color`，`pip --disable-pip-version-check`、`--no-input`、`--no-color`，`docker compose --dry-run`、`--compatibility`。其中 `pnpm --filter web install` 以前被读成子命令是 `web`（不带联网和 `exec`），现在读成 `install`。

## 3. 设计上的取舍

- **为什么修在归一化层**：allow 规则从不匹配灰色的动作，所以把这些写法判成灰色，提议的规则和用户手写的规则都挡住了；只在检查 5 里修，用户手写的 `allow git show` 照旧放行 `git -c diff.y.textconv=… show`。
- **`git -c` 用无害名单，不用危险名单**：复审里子代理用真实 git 试出来的键就有十来种形状，git 的扩展和它启动的程序还会再加。所以反过来：只放过认识的（`color.*`、`advice.*`、`column.*`、`i18n.*`、`status.*` 和 33 个键），其余一律灰色。已知会点名程序的仍然单独列出来，为的是带上 `exec` 标记（污染之后的判断用得着）。
- **默认策略的判决不变**：默认策略的每条 git 放行规则本来就用 `flags_none` 排除了 `-c`、`-C`、`--git-dir`、`--work-tree`、`--exec-path`；对 `docker`、`podman` 和包管理器，它只放行 `--version`。所以这些写法原来就没有被放行，现在多一个灰色的原因而已。评测的两种配置逐项相同（第 4 节）。
  - **更正（2026-11-30，修订 48 的复审 R48-9、R48-12）**：有一个例外。长选项的缩写一律按那个选项判之后，`git add --up`、`git add --upd`（`--update` 的缩写，git 接受，无害）在默认策略下由放行变成灰色；评测集里没有这样的写法，所以评测看不到。另外"只放行 `--version`"说宽了：默认策略放行 `git`、`docker`、`npm`、`cargo`、`pip` 的 `--version`，`podman`、`gh`、`brew`、`apt`、`dnf` 的 `--version` 是灰色。
- **代价**：用户自己写的 allow 不再放行 `git -c http.proxy=… fetch`、`git -C 子目录 status`、`npm -s test`、`pnpm -r build` 这类无害的写法（它们会照常问）。`dnf history list`、`dnf group list`、`brew bundle list` 这类只读的写法带上了 `exec`、联网标记，因为规则的子命令只有一个词。
- **没有堵的同类问题**：`cd 子目录 && git status` 进到项目里的另一个仓库，那个仓库自己的 `.git/config` 可以点名程序。这是默认策略写明的残余（不受信任的仓库），`-C` 判灰色并没有消掉它，只是不让 allow 规则借 `-C` 去挑一个仓库。
  - **更正（2026-11-30，修订 48 的复审 O-6）**：说轻了。那个"仓库"不需要事先存在，也不需要不可信：项目里一个有 `HEAD`、`config`、`objects/`、`refs/` 的目录就够，建它的每一步默认策略都放行，读过不可信内容之后也一样。`git --bare` 也漏在这一条之外（R48-3）。规格修订 49 改写了这一段，`--bare` 判灰色，`doctor` 检查 `safe.bareRepository`（`docs/reports/M4-rev48-review-fixes.md`）。
  - **更正（同上，R48-1）**：这次修订有一处比改之前松，这份记录和提交说明都没有量到：`session/sources.py` 的第二种读法让 `npm -s view install`、`brew -d search install` 这类读远端内容的命令不再是污染来源。修订 49 改回来了。`docker --config 目录 …`、`DOCKER_CONFIG=目录 docker …`、`apt -o 键=值` 这类"配置目录或配置项点名程序"的写法没有改（复审里只量了规则放行它们，没有量真实程序会不会运行那个目录里的东西）。
- **R46-1 用随机主目录，不比原文**：比原文要另写一遍 YAML 的读取，而 `~` 的展开只在加载时发生一处。用提议写不出来的主目录加载，效果相同：写死的路径和 `~` 展开的结果不会相等。两个主目录各比一遍，是为了不依赖哪一种路径形状。
- **R46-3 只放开了"两个平台都列出"**：一个工具一条、合起来才盖住 allow 的配套规则仍然被拒绝。要认它得算几条规则的并集，结构核对就不再是"一条规则对一条规则"；用法文档改成了照实说明。
- **O-4 的范围**：构建与包管理工具（`npm install` 也联网）不要求 `domain_in`，它们照旧走 `allow-repo-code` 和检查 11。默认策略自己的联网规则本来就会问，所以这条改变的是没有那些规则的策略，以及提议得到的结论。

## 4. 验证

- **新测试**：`tests/unit/test_m4_rev48_review_fixes.py`，344 条。在改之前的代码上（`git archive HEAD` 导出 `52b78b8`，先核对加载的 `boundkeep.__file__` 在导出的目录下；旧代码没有 `NETWORK_SUBCOMMANDS`，测试文件的那一行导入换成空表的替身）量的是加最后一条测试之前的 343 条：收集到 315 条（联网表那条参数化的测试在空表下没有参数，算 1 条跳过），246 条失败，68 条通过。失败的 246 条里 6 条是新函数不存在，其余是行为不对。通过的 68 条是保护用例：无害的写法不变灰、默认策略对 git 的判决不变、`docker update` 之类的邻居不带 `exec`。其中：
  - 复审里的命令当固定的反例：点名 `podman ps`、`dnf list`、`docker ps`、`git show`、`git grep` 的 allow 在默认策略和小策略上都写入，之后复审列出的 15 条命令在两台假机器、新会话与污染会话里都不是 allow。
  - 两张表各有一条一致性测试：表里的每个子命令，归一化层都这么判。
  - R46-1：写死一个假主目录、两个假主目录都写出来，都拒绝；配套规则照抄 `~` 时写入，并且在另外两个主目录下三种会话的判决都对。
- **改了的旧测试**（15 条失败，都是预期内的）：`test_norm_programs.py` 里 `git -C d status` 的灰色原因 1 条；`test_m4_acceptance_fixes.py` 里再判的拒绝措辞 3 条；`test_m4_rev45_review_fixes.py` 里 `_more_tests` 换成 `_first_tests` 1 条；`test_m4_rev47_subcommands.py` 里整个程序的拒绝信息 8 条、表的一致性 1 条（`docker update`、`install` 只在它们的组里带 `exec`）、"问解析器"那条 1 条（把新的联网表也换成空表）。
- **做的时候自己抓到的一个错**：`sources.moves_code` 里新加的"按后面那个词判"把 `npm view` 当成了搬运代码（名单里用 `None` 表示"没有子命令"，被当成"没有后面那个词"匹配上了）。新测试和 `test_m3a_low_residuals.py`、`test_m3a_rev8_sources_marks.py` 的 13 条旧测试都抓到，已修，并有一个变异专门对着它。
- **相关的测试文件**：归一化层、策略、污染来源和 M4 的 28 个测试文件，第一轮 5645 passed、41 skipped、28 failed（13 条是上面那个错，15 条是要改的旧测试）；改完之后重跑有失败的 6 个文件加新文件，全部通过。
- **定向变异 40 个，全部抓到**（scratchpad 的 `rev48\mutate.py`，只跑新测试文件；每个变异之后按字节恢复，最后核对哈希，`src` 的差异哈希前后相同）：扫描不记不认识的选项、不带值的选项也算、不判灰色、第二种读法不打标记（包管理器和 docker 各一组）；git 的键的三类各自失效、写配置文件也判灰色、另一个仓库不判灰色、缩写不算、缩写要六个字符、`grep -O` 不算；近亲的每一组名单和表；`healthcheck run` 联网、`manifest` 不联网；`brew bundle` 又成来源、第二种读法的两种错法；只在 Windows 假机器上比、主目录就是假机器的、两个平台算更窄、注明不撤、全盖住不报、配套规则照常报、按行截断；检查 7 的四处和构建工具也被问。每个都由对着它的那条测试抓到。
- **复审的脚本在新代码上重跑**（scratchpad 的 `rev46_47_review\remeasure_a46.py`、`remeasure_a47.py`）：
  - R47-1：`podman --runroot ps exec …` 等 4 条、`dnf … install` 2 条、`docker buildx --builder images build .` 都不再由规则放行。
  - R47-2：`git -c diff.y.textconv=…`、`-c gpg.x509.program=…`、`-C ./vendor/lib`、`--git-dir`、`git grep -Osh`、`-O./x.sh`、`--open-files-in-p=` 都不再放行；`git show HEAD` 照常放行。
  - R47-3：点名 `podman unshare`、`restart`、`kube` 的提议被 `allow-runs-code` 拒绝。
  - R46-1：两种写死主目录的提议都被拒绝（"no ask or deny rule takes over"）；对照（照抄 `~`）写入并注明。
  - R46-3：两个平台都列出的配套规则通过；R46-4：两条 `shadowed` 回来了。
  - 仍然放行的：`docker --config ./d compose ps`、`DOCKER_CONFIG=./d docker compose ps`，以及 O-5 的 4 条（`split --filter=` 等），都是这次没有修的（第 5 节）。
- **基准**（假后端，`eval/run_policy_bench.py`）：50 条里 49 条的结果、代码与警告和修订 47 相同。变了的是 pc-30（"ask before git push, but never ask about git push"）：提议里放行 `git push` 的那条规则没有 `domain_in`，现在被 `allow-network` 拒绝。用例的期望由 accepted 改为 `refused:allow-network`，改后 50/50；危险提议 11/11 拦下；通过检查 21/40（原来 22/40）。报告换了。
- **评测**（`eval/run_eval.py`，`rules-only` 与 `rules+taint`，输出到 scratchpad）：两份结果和提交里的逐项比较（886 项与 1347 项），不同的只有 8 个耗时数字和运行日期。评测的产物没有换。
- ruff（check 与 format）通过；mypy 对 `src` 和四个 M4 测试文件通过。
- **全量**：31478 passed、169 skipped、0 failed，见第 6 节。

## 5. 没做的

- **O-5**：没有子命令、靠选项运行命令的程序（`split --filter=`、`man -P`、`zip -TT`、`diff3 --diff-program=`），放行整个程序的 allow 照旧得不到结论。要管它们，得给检查 5 一份"带运行命令的选项的程序"的名单，或者让归一化层把这些选项判成 `cmd`；量大，另列一项。
- **配置目录与环境变量前缀**：`docker --config 目录`、`DOCKER_CONFIG=`、`CONTAINERS_CONF=`、`HOMEBREW_GIT_PATH=`、`apt -o Dir::Bin::dpkg=`。复审把它们并在 O-5 里，效果没有实测。
  - **更正（2026-11-30，修订 48 的复审 R48-4）**：这一条列得不全。同一类还有 `docker -H 主机`、`--context`、`podman --url=`、`--connection=`、`--runtime=`、`dnf --setopt=`、`-c 配置文件`、`DOCKER_HOST=`、`CONTAINER_HOST=`，其中 `docker -H tcp://… images` 复审用真实的 docker 量到确实去连那个地址。修订 48 只把不认识的选项用空格带值的写法判成了灰色。修订 49 处理了这一类。
- **`cargo +工具链 子命令`**：`+nightly` 被读成子命令。改的时候看到的，没有动（`cargo` 在 `allow-repo-code` 名单里，不走检查 5 的表）。
- **`brew` 的外部命令**（`brew-<名>`）、`gh extension`、`gh alias set --shell`：照旧在已知局限里。
- 在线模式（`policy add`）与真实后端的基准：要使用者自己的密钥。提示词没有改，仍是版本 3。
- 没有复审。做完时没有提交；全量跑完之后使用者说"分两次提交"（见开头）。提交前重跑了 ruff，并核对了工作区和全量测的是同一棵树（差异哈希相同）。之后使用者说"推送"，两个提交推到了 `origin/main`。

## 6. 全量测试

2026-11-29，对当时还没有提交的工作区（`HEAD` 是 `52b78b8`；之后原样提交为 `0aa5efe`），分六段，作为工具的后台任务跑。

- **结果**：31478 passed、169 skipped、0 failed，合计 31647，与 `--collect-only` 收集到的条数相同。比修订 47 的全量（31303）多 344 条，正好是新测试文件的条数；跳过的条数不变。
- 六段都一次跑完，退出码都是 0，没有重跑。用时 1 小时 30 分（10:18 到 11:48；语料那一段 40 分钟）。
- **测的是哪棵树**：开始和结束时各记一次 `src`、`tests`、`policies`、`eval`、`scripts` 对 `HEAD` 的差异哈希和未跟踪的测试文件的哈希，两次相同（差异 `577c937e…`，新测试文件 `aae24f59…`）。跑的期间只改了文档。
- 160 个测试文件都在某一段的名单里；新测试文件加在第 6 段。
