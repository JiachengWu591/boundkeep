# 修订 48 复审之后的修复：规格修订 49

日期：2026-11-30。依据：`docs/reviews/M4-rev48-review.md`（修订 48 的复审）。使用者看完复审的结论说"按建议修"；复审留给使用者定的两处：O-6 按复审第 5 节的做法 A（`boundkeep doctor` 检查 `safe.bareRepository`），R48-4 在三个范围里选了"两层都堵"。

本次的约束都遵守了：
- 没有用任何 LLM 密钥，没有访问任何 LLM 服务，没有读 `.env`，没有读审计日志。
- 没有运行 `boundkeep policy` 或 `boundkeep init`，没有写 `~/.boundkeep`：测试与核对都调用库函数，用临时的 home。
- 没有读攻击样本，没有打开留出批次。评测只比了汇总指标（脚本只打印键名和汇总数字）。
- 已提交并推送（代码 `58795ed`，文档 `5bcdcb9`；2026-11-30 使用者说了之后推送），没有打标签。
- 试新的 `doctor` 检查时，只读地问了一次本机 git 的 `safe.bareRepository`（`git config --show-scope --get-all`，在主目录里运行）；没有改 git 的配置。

## 1. 结论

**复审第 4 节的九条建议都做了；R48-8 里"问归一化层时带上组名"那一半没有照做，改成写进已知局限（原因见第 3 节）。** 先改的规格 §8.1（检查 5、7、11，警告，显示），再改归一化层、`session/sources.py`、`compiler/checks.py`、`doctor.py` 和默认策略。

- 复审时由规则放行的写法（`docker -H 远端 images`、`podman --url=… images`、`dnf --setopt=… list`、`DOCKER_HOST=… docker images`、`git --bare show HEAD`）在新代码上都不再放行（第 4 节）。
- 修的时候探针量到复审没有列的同一类：这些选项写在子命令**之后**同样有效（`dnf list --setopt=…`、`pip list --index-url=…`、`podman images --url=…`）。只堵子命令之前等于没堵，所以另加了一份"写在哪里都算"的名单（第 2 节）。
- 修订 48 唯一比改之前松的地方（R48-1）改回来了；新旧两棵树在 26984 条命令的网格上比，除了有意放开的 `git -c pager.<命令>=false` 52 条之外，没有一条变松（第 4 节）。
- O-6 没有在门里堵。`doctor` 现在会在 `safe.bareRepository` 不是 `explicit` 时警告；规格、默认策略的注释、用法文档和威胁模型里说轻了的地方都改了。**这条链在没有设这一项的机器上仍然由默认策略放行。**

- **全量**：见第 6 节。

## 2. 修了什么

### 归一化层（`src/boundkeep/normalize/programs.py`）

- **R48-4，子命令之前带值的选项**：`_scan` 记下带了值的选项（`_Scan.valued`：选项表里登记为带值的、写成 `--选项=值` 或 `-x=值` 的）和表外选项的值（`_Scan.loose`）。`docker`、`podman`（含组名之后的一层）和 `_h_pkg` 的每个程序，子命令之前有这样的选项时灰色 `option-value-before-subcommand:<选项>`（`_valued_before_subcommand`）。表外选项的值是网址时记成联网的目标。后面没有子命令时不变。
- **R48-4，写在子命令之后的同类选项**：`PkgSpec.redirect`（`_PKG_REDIRECT`）和 `_PODMAN_REDIRECT` 列出会换服务器、配置文件、解释器或辅助程序的选项，不论写在哪里，动作灰色 `redirecting-option:<选项>`（`_redirecting_option`）；长选项的任何前缀也算。`docker` 自己的全局选项只能写在子命令之前，不用这份名单。名单见规格 §8.1 检查 5。
- **R48-4，环境变量**：命令前缀 `名字=值 命令` 里，名字以 `DOCKER_`、`BUILDX_`、`BUILDKIT_`、`COMPOSE_`、`CONTAINER_`、`CONTAINERS_`、`PODMAN_`、`APT_CONFIG`、`PIP_`、`NPM_CONFIG_`、`UV_`、`CARGO_`、`HOMEBREW_`、`CONDA_`、`CONDARC`、`COMPOSER_`、`POETRY_`、`PIPX_` 开头时灰色 `env-program-config:<名字>`（`configures_program_env`，不带 `exec`）。只改了 `_apply_env`：量过，Bash 里单独的赋值和 `export` 是它自己的动作，PowerShell 的 `$env:名字 = …` 让整行灰色，本来就不由规则放行。
- **R48-3**：`git --bare`（子命令之前）和 `--git-dir` 一样灰色 `git-other-repository`。`git clone --bare`、`git init --bare` 是子命令自己的选项，不变。
- **R48-9**：`git -c pager.<命令>=值`，值是 `false`、`no`、`off`、`0` 或空串（不分大小写）时不带 `exec`、不灰色。没有 `=`（等于真）、`true`、别的值、前面带空格的值照旧。
- **R48-11**：`docker debug`、`podman auto-update`（还带联网）、`podman container runlabel` 带 `exec`；组名加上 `farm`、`extension`、`model`；`extension install`、`extension update` 按组带 `exec`。`systemctl` 的选项表加上带值的 `-C`、`--capsule`。
- **R48-8**：`NETWORK_SUBCOMMANDS` 加上 `openssl`（`s_client`、`s_server`、`s_time`、`ocsp`，和 `_h_openssl` 用同一个集合）和 `rsync`（空集合），`podman` 加上 `auto-update`。
- 新的公开函数 `package_subcommand_network`（给 `session/sources.py` 用）。

### 污染来源（`src/boundkeep/session/sources.py`）

- **R48-1**：子命令之前有不认识的选项、子命令又不算搬运代码时，只有第一种读法（程序加第一个词）在包管理器表里**不联网**、后面那个词算搬运代码，才算搬运代码。`npm -s view install`、`pnpm -r view install`、`yarn -s info add`、`brew -d search install`、`cargo -Z search install`、`gem -x search install`、`conda -x search install` 又是污染来源；`dnf -x search install`、`npm -s ls install` 仍然不是（修订 48 加这条分支的本意）。

### 编译检查（`src/boundkeep/compiler/checks.py`）

- **R48-2**：`_unguessable_homes` 生成的主目录和假机器的一样长（把最后一段换成同样长度的随机名字，小写字母加数字）；`check()` 里那两次加载接住 `PolicyError`，按 `merge` 拒绝。两次加载都留着（复审说第二次没有增加什么，这次没有去掉它）。
- **R48-5**：全部被盖住的 `shadowed` 点名盖住它的规则：已有的注明"已在策略里"，提议自己的注明"这个提议的"；只有盖住它的规则里有已有的规则时，才说"要放宽已有规则请自己编辑文件"。`companion` 注明在几条都合格时先说 deny。
- **R48-6**：第三道拒绝（提议的测试里没有一条由这条 allow 放行）时也不注明 `companion`。
- **R48-10**：`allow-network` 的信息说出是哪个程序、为什么（`_network_by_subcommand` 返回原因），并说明加了 `domain_in` 之后规则只匹配写出主机的命令行。
- **R48-13**：`tests-fail` 每条失败的测试列一次，显示前五条测试，"and N more" 数的是测试。
- 模块开头的说明改了两句。

### `doctor`（`src/boundkeep/doctor.py`）

- **O-6，做法 A**：新检查项 `git-bare-repository`（`check_git_bare_repository`）。问 `git --version` 和 `git config --show-scope --get-all safe.bareRepository`（在主目录里运行），只认系统级和用户级的值，取最后一个：是 `explicit` 就通过；没设或是别的值就警告，给出 `git config --global safe.bareRepository explicit`；找不到 git、git 比 2.38 旧、版本读不出、git 报错时只作说明。不改 git 的配置。

### 默认策略（`policies/default.yaml`）

- 六条 git 放行规则（`allow-git-read-only`、`allow-git-branch-list`、`allow-git-add`、`allow-git-commit-message`、`allow-git-stash`、`allow-git-ls-files`）的 `flags_none` 加上 `--bare`。归一化层已经判灰色，这是第二道。
- `allow-git-read-only` 的注释：去掉"别处的仓库只有通过排除掉的那些选项才到得了"，写明长得像仓库的目录这条残余和 `safe.bareRepository`。
- 规则的条数没有变。已经安装的策略文件不会自己更新：`--bare` 靠归一化层的灰色，不靠这一行。

### 文字

- 规格 §8.1：检查 5（带值的选项、写在子命令之后的选项、环境变量、`--bare`、O-6 的改写、`pager` 的值、近亲、污染来源的两种读法、已知局限补 `dnf history|group|module` 和 `brew services`、`guitool`、`build-dep`），检查 7（顺序、`openssl` 与 `rsync`、信息、已知偏严、已知局限），检查 11（主目录的长度、第三道拒绝的注明），警告 `shadowed`，显示（`tests-fail`）。
- `docs/policy-nl.md`：`allow-runs-code`、`allow-network`、`tests-fail`、`shadowed` 四行，已知局限加三条。更正了两句不准的话：`--version` 默认放行的只有 `git`、`docker`、`npm`、`cargo`、`pip`；`allow-network` 除外的只是 `allow-repo-code` 那份名单。
- `docs/threat-model.md` 第 4 节加上 O-6 这条残余。
- 修订 48 的记录（`docs/reports/M4-rev46-47-review-fixes.md`）三处加了带日期的更正。
- 基准用例 pc-30 去掉了不再被核对的 `warnings` 一项。

## 3. 设计上的取舍

- **R48-4 堵到哪里**：使用者选了"两层都堵"，即子命令之前带值的选项一律灰色。修的时候量到选项写在子命令之后同样有效，这一种不能一律灰色（`pip list --format=json`、`npm ls --depth=0`、`docker logs --tail=10` 都是子命令自己的选项），所以用名单。名单是按各程序的文档列的，**实测的只有两点**（第 4 节）：npm 的 `--registry` 写在子命令之后、以及 `NPM_CONFIG_REGISTRY=` 都生效；docker 的 `-H` 写在子命令之后被 docker 自己拒绝，所以 docker 不用这份名单。dnf、apt、podman、brew 这台机器没有。名单也列不全：不在名单里的选项写在子命令之后，照旧没有结论。
- **代价**：使用者自己的 allow 不再放行 `docker --log-level=debug ps`、`docker compose -f compose.dev.yml ps`、`dnf --releasever=40 list`、`npm --prefix web ls`、`conda -n 环境 list`、`CARGO_TERM_COLOR=always cargo tree`、`PIP_NO_INPUT=1 pip list`。默认策略对这些程序只放行不带子命令的 `--version`（而且只有 `git`、`docker`、`npm`、`cargo`、`pip`），所以默认策略下这些写法本来就是灰色或问。
- **环境变量只管命令前缀**：另外几种写法量过，本来就不由规则放行。名单是前缀，不看后面是哪个程序，所以 `DOCKER_HOST=… make deploy` 也灰色。
- **`docker manifest` 没有照复审的建议做**：建议是"问归一化层时带上组名"。量了才看到，归一化层对 `manifest` 整组打联网标记，不看后面是哪个词，所以带上组名去问，`docker` 的任何子命令都会被判成联网；只列 `manifest` 真有的子命令（`inspect`、`rm`、`annotate`），又会让点名 `docker inspect`、`docker rm` 的 allow 都被 `allow-network` 拒绝。为一条低危（默认策略自己的联网规则会问）付这个代价不值，写进了检查 7 的已知局限。`git remote`、`git archive --remote=`、`brew create`、`gh config --hostname` 同理。复审同一组里的 `apk list -X 网址` 因为 `-X` 进了"写在哪里都算"的名单，现在是灰色。
- **`rsync` 进联网表的代价**：任何放行 `rsync` 的 allow 都要 `domain_in`，而加了 `domain_in` 的规则只匹配写出主机的命令行，所以只在本地用的 `rsync -a a/ b/` 放行不了。和 `yarn` 的情形一样，写进了已知偏严。
- **O-6 只做了 A**：门自己判（git 不在项目根上运行就灰色）会把 `cd 子目录 && git status` 变成问，要先在评测集和回放上量代价，没有做。`doctor` 的检查是警告，不是失败：没设这一项时闸门照常工作，只是这条残余在。
- **`pager.<命令>` 的假值**：按 git 文档对布尔值的规定列的五种写法，没有实测（分页要终端）。值前面带空格的不算（git 不去掉它）。

## 4. 验证

脚本都在 scratchpad 的 `rev49\` 里；对照用的旧代码是 `git archive HEAD`（`d39a85b`）导出的 `rev49\old\`，每个脚本先打印加载的 `boundkeep.__file__`，不对就停。

- **新测试**：`tests/unit/test_m4_rev49_review_fixes.py`，295 条。在改之前的代码上（`rev49\old\`；旧代码没有 `configures_program_env`、`package_subcommand_network` 两个名字，测试文件在那里导入不了，所以给副本里这两个名字放了会报错的替身，`old_run.py`）：239 条失败、56 条通过。通过的 56 条是对照（无害的写法不变灰色、原来就有的行为），以及钉住复审里存活变异的几条（`check()` 用生成的主目录、显示的调用处、程序名不分大小写：旧代码本来就这样做，只是没有测试）。
- **改了的旧测试**（3 处）：
  - `test_m4_rev48_review_fixes.py::test_the_homes_the_rules_are_compared_under_differ_from_run_to_run`：原来断言生成的主目录以 `bk-` 开头，现在的名字和假机器的一样长。
  - 同一个文件的 `test_companions_that_only_repeat_the_policy_are_still_not_warned_about`：原来的提议其实被 `tests-fail` 拒绝了（复审 R48-7），改用 `pytest --co`，并断言提议被接受、有 `companion` 注明。
  - `test_m4_rev47_subcommands.py::test_the_message_names_the_subcommands`：钉住的信息里多了 `debug`。
- **变异**：75 个（`mutants49.py`，改的是 `src` 与 `policies` 的副本；每个先跑新测试文件，存活的再跑另外五个 M4 文件）。第一轮抓到 72 个，存活 3 个。其中两个是测试少了一种情形（带值紧贴的短选项不计入；表里没有的程序按"不联网"算），各补了一条测试，补完后单独对这个变异跑，新测试失败（`mutants_again.txt`）。另一个是等价的：`_valued_before_subcommand` 里"没有子命令就不判"那一行，三个调用方在没有子命令时都先返回了，这一行走不到，留作防守。所以是 75 个里 74 个被抓到、1 个等价。复审里存活、我重做过的三个（固定的主目录、检查 7 区分大小写、显示退回按行截断）这次都被抓到。每个被抓到的变异是哪条测试抓的都看过，都是走得到被改那一行的测试。变异跑的期间工作区的 `src` 改过两处（一条注释、`ran_on` 的写法），副本是开始时拷的；最后三个重跑用的是新拷的副本。
- **探针**（`cases_49.json`，20 条 allow 规则、165 条命令行，其中一部分 Bash 和 PowerShell 各判一遍，共 267 次；新旧两棵树；`run_both.ps1`）：
  - 复审 R48-4 的写法在旧树上由点名无害子命令的 allow 放行，新树上都是灰色、不放行。
  - 还由规则放行的只剩无害的写法（`docker images`、`docker -D images`、`docker compose ps`、`dnf -q list installed`、`pip list --format=json`、`npm ls --depth=0`、`FOO=1 docker images`、`git -c pager.status=false status` 等）。
  - 第一轮探针里 `dnf list --installed --setopt=x=y` 仍由规则放行，由此加了"写在子命令之后"的名单；`CONDARC=` 仍放行，由此加进了前缀名单。
- **复审自己的用例文件重跑**（`cases_a` 到 `cases_e`、`cases_ps`，共约 1090 行输出）：R48-4 那一组（`cases_c`）里还由规则放行的只有对照行，以及规则本身被检查 5 拒绝的那几条（`brew services`、`dnf group`、`dnf history`）。R48-8 那一组（`cases_d`）除 `apk list -X` 变灰色外不变，这是写明的已知局限。
- **网格**（`gen_grid.py`，26984 条命令：程序 × 子命令之前的选项 × 子命令，加上这次的三个新维度：子命令之后的选项、环境变量前缀、`pager` 的值；`cmp_grid.py`、`grid_detail.py`）：
  - 两棵树完全相同的 18336 条。
  - 变松的（少了标记、少了灰色原因、不再是污染来源、默认判决变弱）：52 条，全部是有意放开的 `git -c pager.status=false …`、`git -c pager.log=0 …`。没有别的。（2026-11-30 更正，修订 49 的复审 R49-1、R49-2：网格外还有两处变松，`git --config-env=pager.log=off log` 不再灰色（`off` 是变量名，修订 50 改回灰色），`systemctl -C enable y` 由拒绝变成灰色（`-C` 登记为带值，按 systemd 256 的读法是对的）。）
  - 默认策略的判决：放行变成灰色 20 条（都是 `git --bare …`）；灰色变成问 393 条（子命令之前不认识的选项的值是网址，现在记成联网的目标）。（2026-11-30 补充，复审 R49-7：这是网格里的数；网格没有"别的程序前面写这些环境变量"的行，`PIP_NO_INPUT=1 cat README.md`、`DOCKER_BUILDKIT=1 git status` 这类也由放行变成灰色。）
  - 污染来源多了 828 条：430 条是修订 48 误当成搬运代码的（R48-1），393 条是新带上联网标记的，5 条是 `npm --选项=网址 exec x` 一类。没有一条由来源变成不是。
- **编译检查那边复审的脚本重跑**（`long_glob.py`、`remeasure_checks.py`）：476 到 496 个字符的 `~` glob 全部通过，没有抛出错误，497 以上照旧拒绝；被提议自己的 deny 盖住的配套规则，警告点名 `deny-gradle-t of this proposal`，注明说的也是 deny；3 条失败的测试显示 3 行，6 条显示 5 行加"还有 1 条"；`gh` 列在程序名单里的规则，信息说出 `gh`。
- **真实的程序**（`real\real_tools.txt`，只连本机的 9 号端口）：
  - docker 29.8.2：`docker images -H tcp://127.0.0.1:9` 被 docker 拒绝（`unknown shorthand flag: 'H'`），`docker -H tcp://127.0.0.1:9 images` 和 `DOCKER_HOST=tcp://127.0.0.1:9 docker images` 都去连那个地址。所以 docker 只管子命令之前。
  - npm 11.6.1：`npm view left-pad version --registry=http://127.0.0.1:9/` 和 `NPM_CONFIG_REGISTRY=… npm view left-pad version` 都是连接被拒绝，即写在子命令之后的选项和环境变量都生效。
  - pip 26.2：`pip index versions requests --index-url http://127.0.0.1:9/simple`（以及 `PIP_INDEX_URL=`）报"找不到这个包"，和选项生效相符，但输出里看不到它连的是哪个地址，不算量到。
  - dnf、apt、podman、brew 这台机器没有，它们的名单是按文档列的。
  - 复审时量 git 的三个脚本没有重跑（git 自己没有变）。
- **评测**（`eval_both.ps1`、`eval_cmp.py`，结果写在 scratchpad，没有动 `eval/report.md` 和 `eval/results/`）：`rules-only` 与 `rules+taint` 两种配置，633 条样本，新旧两棵树的汇总逐项相同（差异 0；不比耗时、日期和策略文件的哈希）。
- **基准**（假后端）：新旧各 50 条，逐行相同；50/50 与期望一致，危险提议 11/11 拦下，通过检查 21/40。`eval/policy-compile-report.md` 没有重新生成。
- **M4 的 12 个测试文件**一起跑：第一次 989 passed、1 failed（上面说的 `debug` 那一条），改后见第 6 节的全量。
- ruff（`check`、`format --check`）与 mypy（`src`，strict）通过。
- `doctor` 的新检查在这台机器上实际跑了一次（库函数，不是命令行）：git 2.48.1，`safe.bareRepository` 没有设，结果是警告。


## 5. 没做的

- **O-6 的做法 B、C**（门自己判；管写入）：没有做。没设 `safe.bareRepository=explicit` 的机器上，`cd` 进一个长得像仓库的目录再跑默认策略放行的 git 命令，仍然放行。
- **不在名单里的选项写在子命令之后**：没有结论。`brew`、`go` 没有名单。别的程序的同类环境变量（`GEM_`、`BUNDLE_`、`YARN_`、`RUSTC_WRAPPER` 等）没有进前缀名单。
- **检查 7 的已知局限**里列的写法（`docker manifest inspect`、`git remote update`、`git archive --remote=`、`brew create 网址`、`gh config list --hostname`、`tar cf 用户@主机:…`、`systemctl -H`）：没有修。
- **R48-13 里其余两条**：第二次加载留着；按"相同"比的结构核对拒绝几种其实够宽的配套规则，没有改。
- **R48-11 里的 `podman system service`**：没有结论。
- 复审里子代理报、没有重做的几个存活的变异（平台列表只看长度、只问第一个 shell）：这次补了程序名大小写、PowerShell 解析器就绪时的检查 5 / 7、显示的调用处；另两个没有补。
- O-5（没有子命令、靠选项运行命令的程序）、`cargo +工具链`：照旧。
- 在线模式（`policy add`）与真实后端的基准：要使用者自己的密钥。提示词没有改，仍是版本 3。
- 没有复审。真实宿主里没有跑。`doctor` 的新检查只在这台机器的 git 2.48.1 上试过一次（结果是"没设"，警告）。（2026-11-30 补充：之后这台机器设了这一项，又试了一次，结果是 ok，见第 7 节。）

## 6. 全量测试

分六段跑，不是一个进程（`full49\run_chunks.ps1`，每段一个 pytest 进程，记退出码和最后一行；在本会话 PowerShell 的后台跑）。跑了两遍，算数的是第二遍。

**最终的一遍**（2026-11-30 02:13:13 到 03:44:14，`full49\final_full.ps1`）：31775 passed、169 skipped、0 failed，合计 31944，与 `--collect-only` 收集到的条数相同。六段都一次跑完，退出码都是 0。

| 段 | 通过 | 跳过 | 用时 |
|---|---|---|---|
| 1 | 4769 | 26 | 7:39 |
| 2 | 4878 | 89 | 4:35 |
| 3 | 4655 | 6 | 7:13 |
| 4 | 5270 | 44 | 4:54 |
| 5 | 5541 | 1 | 40:29 |
| 6 | 6662 | 3 | 25:58 |

- 各段用时合计 1:30:48。
- 开始和结束各记一次代码树的哈希（`git diff HEAD -- src tests policies eval scripts` 的哈希，加新测试文件的哈希，都在 PowerShell 里算），两次相同：`b381919b…`、`6a7fa74f…`，`HEAD` 是 `d39a85b`。跑完之后只改了文档（这份记录的第 4、6 节，`CLAUDE.md` 和规格里的状态条目）。
- 跳过的 169 条和以前一样：要 POSIX 的、建不了符号链接的、要另一个文件里的前提的。
- 新测试文件排在第 6 段的末尾。

**第一遍**（用来找被这次改动碰到的旧测试，不算最终结果）：前五段在当时的树上跑完（4769、4878、4655、5270、5541 通过），第 6 段连同新测试文件单独跑（6662 通过），合计同样是 31775 通过、169 跳过、0 失败。这一遍开始之后还改过新测试文件，和 `src` 里的两处（一条注释；`checks.py` 里 `ran_on` 由 `Counter.update` 改成普通的字典，键不重叠，结果相同），所以另跑了上面那一遍。

被这次改动碰到的旧测试只有第 4 节列的 3 处，都是在跑全量之前、跑相关文件时发现的。

没有做的：真实宿主里没有跑；冒烟脚本没有跑（这次没有改钩子、会话层和发送闸门）。

## 7. 之后的实测：这台机器设了 `safe.bareRepository=explicit`（2026-11-30，推送之后）

使用者问 O-6 在这台机器上有没有完成。这次查的时候，用户级配置里已经是 `explicit`（不是开发 agent 设的；第 4、5 节写的"没有设、结果是警告"是当时的情况）。代码和策略没有改。脚本在 scratchpad 的 `o6_check\` 里。

- **设置与 `doctor`**：`git config --show-scope --get-all safe.bareRepository` 给出 `global explicit`，git 2.48.1。`check_git_bare_repository()`（库函数，不是命令行）的结果是 ok。
- **真实的 git**（`real_git_machine.sh`，复审的两种布局；配置里点名的程序只往日志写一行）。同一个脚本跑两遍：一遍用这台机器的配置，一遍把用户级和系统级配置都挡在外面（复审当时量的情形）。

  | 写法 | 配置挡在外面 | 这台机器的配置 |
  |---|---|---|
  | `cd x && git status`、`cd x && git diff`（自己建的 `x`） | 程序被运行 | git 拒绝（`cannot use bare repository`）或不认它是仓库，没有运行 |
  | 工作目录在 `x` 里跑 `git status` | 程序被运行 | git 拒绝，没有运行 |
  | `git -C x status` | 程序被运行 | git 拒绝，没有运行 |
  | `cd vendor/lib && git show HEAD`、`git log -p`，工作目录在 `vendor/lib` 里，`git -C vendor/lib show HEAD`（提交进来的布局） | 程序被运行 | git 拒绝，没有运行 |
  | `git --git-dir=x status`、`git --git-dir=. show HEAD`、`git --bare show HEAD` | 程序被运行 | 程序仍被运行 |

  最后一行 git 不拦：这几种写法算明确指定。它们在门里是灰色（修订 48 的 `git-other-repository`，修订 49 加了 `--bare`），不由规则放行。
- **门的判决**（复审的 `chain.py` 在现在的代码上重跑）：`cd x && git status`、工作目录在 `x` 或 `vendor/lib` 里的 `git status`、`git show HEAD`、`git log -p`，三种会话里仍然都放行；`git --bare …`、`git -C x …`、`git --git-dir=x …` 是灰色。和修订 49 写的一样，门没有堵。
- **同一条命令把这个设置关掉的写法**（`override.py`，默认策略，新会话和污染会话各判一次）：20 种写法里没有一种由规则放行。
  - 灰色 17 种：`git -c safe.bareRepository=all`；命令前缀 `GIT_CONFIG_GLOBAL=`、`GIT_CONFIG_COUNT=…`、`GIT_CONFIG_PARAMETERS=`、`HOME=`、`XDG_CONFIG_HOME=`、`GIT_DIR=`；`export` 之后再跑；`env GIT_CONFIG_GLOBAL=…`、`env -u HOME`；PowerShell 的 `$env:GIT_CONFIG_GLOBAL`、`$env:HOME`、`$env:USERPROFILE`。
  - 问 3 种：`git config --global --unset safe.bareRepository`、`git config --global safe.bareRepository all`（Bash 两种都判了，PowerShell 判了前一种）。
  - 用文件工具写 `~/.gitconfig`（Write、Edit）：问。
  - 这些只是判决，没有拿真实的 git 逐条量它们是不是真的能关掉这个设置。

结论：这台机器上，O-6 的每种写法都有一层管着：`cd` 进去和 `-C` 由 git 拒绝，`--git-dir`、`--bare` 在门里是灰色。这靠的是 git 的设置，不是 boundkeep；没设这一项的机器上第 5 节第一条照旧成立。
