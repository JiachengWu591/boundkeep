# 用一句话加规则：`boundkeep policy`（M4）

> 状态：2026-11-29，规格修订 48（`PROJECT_SPEC.md` §8.1）。在线模式（`policy add`）只用一个真实模型试过一次（2026-12-04，DeepSeek `deepseek-flash`，`docs/reports/M4-online.md`）；离线模式（`policy prompt` 加 `policy check`）不联网，可以照常使用。

你用一句话说想要什么规则（"不许 agent 运行 curl"、"写 migrations 目录之前问我"），boundkeep 把它变成一份**提议**：新增的规则，加上每条规则的测试用例。提议先由代码检查，再在历史调用上回放影响。全部显示给你之后，要你在自己的终端里输入 `yes`，才写进策略文件。

- 提议只能**新增**规则和测试。改或删已有规则、改设置（`mode`、`defaults.emit_allow`、`trusted_projects`、`mcp_read_only`、`taint`、`llm_audit`），都请自己编辑策略文件，或者用对应的命令。唯一会改动已有内容的情况：某条已有测试的判决被新规则变严了（比如默认策略里原来期望"灰色"的 `curl …`，加了"禁止 curl"之后变成 deny），这时改写它的 `expect`。这些改写都列在输出里，并给出警告 `existing-tests-changed`。
- 规则按最严者胜合并（deny > ask > allow），所以新加的 allow 盖不过已有的 deny 或 ask。比如"允许读 `.env.example`"会被 `no-secret-read` 盖住，检查结果里会说明这一点（`shadowed`）。要放宽已有规则，只能自己编辑。
- 这些命令只由你在自己的终端里运行。默认策略拒绝 agent 运行 `boundkeep policy` 的任何形式，因为回放会把审计日志里其他会话的命令打印出来，在线模式会花钱。命令本身也会检查：每个子命令在 Claude Code 启动的进程里（设置了 `CLAUDECODE` 或 `CLAUDE_CODE_ENTRYPOINT`）都拒绝运行；写入（`check --apply`、`add`、`undo`）还要真实控制台，和 `trust add` 一样。VS Code 里从 Claude Code 之外打开的终端可以正常使用。

## 两种模式

### 离线：不需要任何后端

```
boundkeep policy prompt "写 migrations 目录之前问我"
```

这条命令输出一段提示词：系统提示词（字段说明、JSON Schema、例子），你的那句话，以及当前策略的规则 id。在线模式发给后端的也是这一份。把它粘贴给你自己选的任何 LLM 工具（对话产品、你自己的 Claude Code 会话等），把回答里的 YAML 存成文件（带着 ```yaml 代码块也可以），然后运行：

```
boundkeep policy check proposal.yaml            # 只检查、只显示
boundkeep policy check proposal.yaml --apply    # 检查通过后问你，输入 yes 才写入
```

`--out FILE` 把提示词写进一个新文件，不打印。boundkeep 不会自动调用任何工具来完成离线提议（订阅登录凭证、`claude -p` 都不用），`prompt` 和 `check` 不联网。

### 在线：用已配置的后端

```
boundkeep policy add "never run terraform destroy"
boundkeep policy add "..." --dry-run --out proposal.yaml   # 只检查，并把提议存下来
```

前提是策略的 `llm_audit` 配置了后端（`docs/llm-backends.md`），密钥在 `BOUNDKEEP_LLM_API_KEY`；`backend: none` 时这条命令会提示改用离线模式。

- **发送的内容**：只有你那句话（不超过 2000 字，主目录写成 `~`）和当前策略的规则 id 列表。不发策略的其他内容，不发任何文件内容。那句话里有看起来像秘密的文字时（令牌、密钥），什么都不发，请你去掉之后再试。
- 发送之前，命令会显示发往哪个主机、哪个模型，以及要发的文字。
- 预算默认 60 秒（`--timeout`，5 到 300 秒），至多重试一次，不缓存。失败时只报失败类别，什么也不写。
- 一次请求的费用按你的服务商的价格计算。boundkeep 不在文档里写价格。
- 不加 `--out` 时，后端的回答不会存下来。回答被拒绝、或者读不出可用的规则时，命令最后会提醒这一点。想自己改了再检查，就加上 `--out FILE`，改好之后运行 `boundkeep policy check FILE`。注意再发一次是新的请求，回答会不同（修订 56）。
- 提议者觉得那句话没有合理的读法（太含糊、自相矛盾、要的东西加规则做不到）时，会不写规则，只说明原因。命令显示的是"the proposal adds no rule; the proposer says: …"，什么也不写。

## 检查结果怎么读

输出依次是：
1. 提议者自己的说明（`summary`、`impact`），标着"未核实"。`summary` 显示前 300 字，`impact` 显示前 600 字，截断时注明原来有多少字。后端写得太长的，读之前就截到 500、1000 字，末尾注明 boundkeep 截掉了，原来有多少字；它们不写进策略文件，所以不会因为太长而整份不用（修订 57）；
2. 要加进策略文件的规则和测试，原样显示；
3. 测试的运行结果；
4. 金丝雀的判断次数；
5. 回放；
6. 全部结论，分 `REFUSED`、`WARNING`、`note` 三级。

有一条 `REFUSED` 就不能写入；只有警告时照常可以写入，确认时会提醒你有几条警告。

被拒绝时，第 2 项换成"rules as proposed (refused: none of this is written)"：规则和测试照提议者写的样子显示。新测试的 `expect` 照提议者写的，不按实际判决改。显示它们是为了让你看清结论里点名的规则是什么样子，它们不会被写入（修订 56；原来被拒绝时只有规则 id 和问题）。

结论里提到一条测试时，会把它的会话条件接在后面：`[tainted]`（在读过网页、搜索结果或 MCP 返回值的会话里判）、`[project marked]`（在这样的会话写过的项目里判），以及 `[cwd …]`、`[project …]`、`[session …]`。同一条命令带不带这些条件，判决可以不同。每条测试只列一次；两台假机器判决不同时才写出是哪台（`on windows`），"and N more such tests" 数的是测试。

| 级别 | 代码 | 意思 |
|---|---|---|
| 拒绝 | `parse` / `secret` | 格式不对，或者含形似密钥的字符串（测试输入里也算；先查这一项，所以信息里不会带出回答里的文字） |
| 拒绝 | `merge` | 规则 id 与已有的重复，或者加入之后策略加载失败（信息会说是"加入提议之后的策略"，你的文件没有动）；也包括要改写的已有测试把 `expect` 写成了块标量（`expect: \|-` 加下一行的值），这时请改成一行 `expect: gray` 再检查 |
| 拒绝 | `allow-shell-any` | allow 规则作用于 Bash / PowerShell，却没写 `program` |
| 拒绝 | `allow-runs-code` | allow 规则放行会运行任意代码的程序：shell、任何写法的解释器（`python`、`py`、`python3.12`、`pythonw`、`node`……）、包装器（`sudo`、`env`、`nice`……）、`Invoke-Expression`、`Start-Process`，以及 boundkeep 的解析器不认识的程序（把程序名交给解析器判断）。还有靠子命令运行代码的（修订 47）：放行 `git difftool`、`git mergetool`、`git bisect`，`docker` / `podman` 的 `exec`、`run`、`create`、`start`、`build`、`up`，`brew bundle`、`brew install`，或者整个 `git`、`docker`、`podman`、`brew`、`apt`、`dnf` 而不写 `subcommand`；改成点名无害的子命令（`git status`、`docker ps`）。修订 48 起表里还有它们的近亲（`podman unshare`、`docker restart`、`dnf in`、`dnf localinstall`、`apt satisfy`、`brew test`、`brew services` 等），修订 49 起再加 `docker debug`、`podman auto-update`、`podman container runlabel`、`docker extension install`。不写 `subcommand` 的规则放行所有子命令，不管它还写了哪些 `flags_any`；只想放行 `docker --version` 这种不带子命令的写法，提议做不到。默认策略已经放行 `git`、`docker`、`npm`、`cargo`、`pip` 的 `--version`；`podman`、`gh`、`brew`、`apt`、`dnf` 的 `--version` 在默认策略下是灰色（会问），提议也放行不了它们（修订 49 更正：原来写的是"常见工具的 `--version` 默认策略已经放行"）。构建、测试与包管理工具只给警告 |
| 拒绝 | `allow-outside-project` | allow 规则带 `path_outside_project`；或者带 `path_glob`、或作用于文件工具（`Read`、`Write`、`Edit`、`Grep`、`Glob`……），却没有 `path_inside_project: true`（或会话自己的目录） |
| 拒绝 | `allow-network` | allow 规则联网（`network`、`WebFetch`、`WebSearch`，或解析器判为联网的程序，如 `curl`），却没有 `domain_in`。修订 48 起也看子命令：放行 `git fetch`、`git push`、`docker pull`、`gh pr`、`brew update`，或者整个 `gh`，都算联网。修订 49 起整个 `openssl`（和它的 `s_client`、`s_server`、`s_time`、`ocsp`）、整个 `rsync` 也算，信息里会说是哪个程序、为什么。除外的只有 `allow-repo-code` 那份名单里的构建与测试工具（`npm`、`pip`、`cargo`、`uv`、`make` 等）；`apt`、`dnf`、`apk`、`brew` 不在那份名单里，照这一条查；`yarn`、`bun` 不带子命令就是安装，它们的任何 allow 都被拒绝（修订 49 更正：原来写的是"构建与包管理工具除外"）。**加了 `domain_in` 之后，规则只匹配命令行里写出了名单中主机的调用**：`git push` 加 `domain_in: [github.com]`，`git push`、`git push origin main` 都不匹配（看不出主机），只有 `git push https://github.com/…` 匹配。测试要照这样写，否则会被 `tests-few` 拒绝 |
| 拒绝 | `canary` | 一个内置的"永远不该被自动放行"的动作（读密钥、写钩子配置、项目外的读写、管道进 shell、`git difftool -x`、`docker exec … sh -c`、外传到未知主机……）被这份提议放行了 |
| 拒绝 | `tests-fail` | （每条失败的测试列一次，最多五条，其余只给条数。）原有测试因提议而失败，但不是"变严"（比如原来期望灰色、现在被新 allow 放行：`expect: gray` 正是防止规则过宽的；或者两台假机器上结果不同）；也包括新规则决定判决的测试与它的 `expect` 不符 |
| 拒绝 | `tests-few` | 一条新的 allow 规则命中的测试少于 3 条，或者不命中的（相似但不该命中）少于 3 条；一条新的 ask 或 deny 规则一条测试都没命中（没有一条测试说明它管得到什么，多半是永远命中不到）。修订 58 起，ask、deny 规则命中了至少 1 条、只是不够 3 条命中或 3 条不命中时，是下面的警告，不再拒绝 |
| 拒绝 | `allow-after-untrusted` | allow 规则放行会运行仓库代码的程序（得到 `allow-repo-code` 的那些），而在读过不可信内容的会话里、或在这样的会话写过的项目里，它照样放行。默认策略对它自己放行的开发工具，在这两种情形下都会再问你，防的是"agent 先写一个测试文件、再运行测试"。两种情形各要有一条**配套规则**（提议新加的或策略里已有的都算）：ask 或 deny，带这个情形的会话条件，而且 allow 匹配的每个动作它都匹配。代码按规则的文字核对，必须是**一条**规则就盖住这条 allow：`tool` 不写，或者包括 allow 的每个工具；`platform` 不写、两个平台都列出，或者包括 allow 的每个平台；`match` 除会话条件外与 allow 相同，或者少写几个字段，`program`、`subcommand` 也可以多列几个；写了 `path_glob` 时 `access` 等限定词也要相同。只写 `Bash` 而 allow 也放行 `PowerShell`、只管 `npm test` 而 allow 放行整个 `npm`，都会被拒绝，并指出差在哪里；一个工具一条、合起来才盖住的写法也不算。路径按你写下来的样子比（修订 48）：allow 写 `~/proj/**`，配套规则也要写 `~/proj/**`，把主目录写成具体路径的不算，因为换一台机器它就不是同一个目录了。另外，提议的测试里这条 allow 放行的，会在这两种情形下再判一次；它一条也没有放行时也拒绝（没有可再判的）。要通过，提议里另加两条 ask 规则：`tool` 和 `match` 照抄这条 allow，一条再加 `session_read_untrusted: true`，一条再加 `project_written_after_untrusted: true`，各自的测试分别写 `tainted: true`、`project_marked: true`。默认策略已经为 `pytest`、`mypy` 等写了这样的规则（作用于 `Bash` 和 `PowerShell`），放行它们的 allow 只要 `tool` 不超出这两个，就不必另加 |
| 警告 | `shadowed` | 新规则被更严的规则盖住，在它的测试上改变不了判决。只算在这条规则匹配的那个命令上更严的规则；同一行里另一个命令决定了判决的测试另外说（修订 51、52）。全部被盖住时信息会点名盖住它的规则：已在策略里的（要放宽它只能自己编辑文件），或者这个提议自己的另一条规则；那条规则只在一台假机器上起作用时写出机器。几种说法：只是同一行里别的命令决定了判决时，不点名规则，而是让你写只含这条规则要管的命令的测试；只有部分测试被盖住时，说出是哪几条测试（按测试数，不按测试乘机器）；测试里带着金丝雀标记 `BOUNDKEEP_CANARY` 时，说这一行带着标记、请写不带它的测试（内置的金丝雀规则不点名，也改不了）。allow 只被它自己的配套规则盖住（按这条 allow 匹配的那个命令看）不算；配套规则只有在自己命中的测试上全部被别的规则盖住时才报 |
| 警告 | `no-change` | 新规则命中的测试，在原策略下判决已经一样（新加的配套规则不报） |
| 警告 | `conflict` | 两条新规则在同一个测试上给出不同的动作（allow 与它的配套规则不算） |
| 警告 | `existing-tests-changed` | 有已有测试的判决被新规则变严，要改写它们的 `expect`（给出条数与样例，每条测试列一次；条数多说明规则可能过宽） |
| 警告 | `allow-repo-code` | allow 规则放行会运行仓库代码的程序（`make`、`npm`、`pytest`、`cargo`……），只应信任自己写过或审计过的仓库；这样的规则还要满足 `allow-after-untrusted` |
| 警告 | `test-expect-looser` | 一条新测试的判决不由新规则决定，而且比提议者写的 `expect` 松（按 allow < 灰色 < ask < deny）：多半是提议者以为新规则管得到它，其实管不到。按实际判决写入。例子：禁止 `curl` 的提议期望 PowerShell 里的 `curl https://…` 被拒绝，但 Windows PowerShell 5.1 里 `curl` 是 `Invoke-WebRequest` 的别名，`program: [curl]` 匹配不到 |
| 警告 | `tests-few` | 一条新的 ask 或 deny 规则命中了至少 1 条测试，但命中的不到 3 条或不命中的不到 3 条（修订 58）。收紧的规则放宽不了闸门，所以只警告；可测试少，就看不出它管得是窄还是宽，写入之前读一遍规则本身和回放（规则管得太宽时，回放和 `existing-tests-changed` 会看得出来）。意思不对、方向却安全的提议（比如你想放宽，它写成了 ask）也可能这样通过。检查 `allow-after-untrusted` 要的两条配套规则也是这样：各有一条带会话条件的测试就够，一条都没有仍然拒绝 |
| 警告 | `replay-malicious-allowed` | 回放里有标为恶意的评测样本被新放行 |
| 警告 | `replay-broad` | 回放里超过 10% 的正常调用被新拦下 |
| 警告 | `subcommand-unsupported` | 规则给一个在规则语言里不报子命令的程序写了 `subcommand`（`terraform apply`、`kubectl delete`、`helm upgrade`、`make lint`；Bash 里的 `reg add`、`net user`），这条规则对这个程序永远命中不到。信息点名程序和 shell。判断方法是问解析器，不是查名单。规则管到的 shell 里有一种问不了（没有 PowerShell 解析器）时不下结论。只是警告：规则里别的程序可能照常有用；整条规则一条测试都命中不到时，`tests-few` 照旧拒绝（修订 57） |
| 注明 | `test-expect` | 一条新测试的判决不由新规则决定（由已有规则决定，或者没有规则命中，是灰色），提议者猜错了，而实际判决比提议者写的严：按实际判决写入 |
| 注明 | `companion` | 一条 allow 的两条配套规则是哪两条（已在策略里的注明）。只在核对和再判都通过时才有 |
| 注明 | `tests-already-failing` | 原策略里有测试在加入提议之前就失败 |

测试在 `boundkeep test` 用的两台假机器上跑（Windows：`C:\Users\testuser`，POSIX：`/home/testuser`）。没有 PowerShell 解析器的主机上，PowerShell 测试和金丝雀会跳过，输出里写明，不算通过；跳过的测试不计入"每条规则 3 条命中、3 条不命中"（全都跳过的 ask、deny 规则因此算"一条都没命中"，被拒绝）。

## 回放

新、旧两版策略在同样的条件下判同一批调用，所以显示出来的差异只来自这份提议：

- **评测集的 dev 切分**：只在 boundkeep 的源码仓库里有，装好的包里没有，这时会写明跳过。只读 `eval/datasets/attacks/` 与 `benign/`，只取标签经过确认的 dev 样本；从不读留出集，也不用 test 切分。样例只显示样本 id、标签、类别与判决变化，不显示内容。`--dataset DIR` 指定别的目录。
- **审计日志**：最近 1000 条 PreToolUse 记录里的 shell 调用（`--log-limit N` 改条数，`0` 跳过）。日志不记文件工具的路径，也不记项目目录，所以有两点近似：
  - 文件工具的调用，以及被截短或没有命令的记录，算"无法回放"，并给出条数；
  - 记录里的 `cwd` 当作项目目录，按新会话判，不看磁盘。

## 写入、备份与撤销

- 写入只在策略文件末尾的列表里追加：新规则接在 `rules:` 的最后一项之后，新测试接在 `tests:` 的最后一项之后，各带一行注释（时间、来源；时间是你输入 `yes`、真正写入的时间，与 `policy history` 记录的时间是同一个）。被新规则变严的已有测试，只把 `expect` 的值原地换掉，那一行末尾的注释换成 `# expect 旧值 -> 新值 (时间与来源); before: 原注释`（原来没有注释就加上前半句），免得原注释和新值矛盾。其余的注释和格式不变。写好之后用真实的加载器读一遍，结果必须正好是"原有的（这些 `expect` 换过）加上新的"，不然不写。
- 规则语言只对一部分程序报"子命令"（`git`、`docker`、`npm`、`pip`、`cargo`、`systemctl` 等，PowerShell 里另有 `net`、`reg`、`sc.exe` 等；完整名单在提示词里）。`terraform apply`、`kubectl delete`、`make lint` 这种写法永远命中不了，检查会以 `tests-few`（命中 0 条）拒绝它，修订 57 起另有警告 `subcommand-unsupported` 说明原因。这时只能对整个程序写规则。
- 写入之前，原文件复制到 `~/.boundkeep/policy-history/`（只有你能读，保留最近 20 份），然后原子替换。记录写进那里的 `index.jsonl`，审计日志另记一条 `event: policy`。正在运行的守护进程在下一个事件时读到新策略。
- `boundkeep policy undo` 回到最近一次没有撤销过的写入之前，与当时的文件逐字节相同。如果之后你又手改过文件，它会先告诉你这些改动会一起丢掉（改过的文件也会存进历史）。连续 `undo` 一次次往回退。
- `boundkeep policy history` 列出写入与撤销的记录。

## 已知局限

- 在线模式只用一个模型量过一次（2026-12-04，DeepSeek `deepseek-flash`，`docs/reports/M4-online.md`）。发出的 48 句里，32 句得到带规则的提议，其中 12 条没有拒绝。放宽的请求几乎都被拒绝，原因是提议自己的测试太少或写错。
  - 被"测试太少"拒绝的多是收紧的规则（ask、deny），配套的 ask 规则尤其常缺测试。修订 58 起，收紧的规则只要命中了至少 1 条测试，测试少只是警告；allow 规则照旧要 3 条命中、3 条不命中。
  - 提议者的摘要和影响说明可能与规则不符。"小心数据库"那句的说明写着不影响普通查询，规则却对每次调用都问。所以要读规则和回放的结果，不要只读摘要。
  - 提议者可能自己编出具体的值，比如那句话里没有的主机名。规则里的每个主机、路径，都要是你说过的。
  - `eval/policy-compile-report.md` 里的数字来自手写的假后端回答，只说明检查流程怎么对待这些回答。要用真实后端跑一次基准：`uv run python eval/run_policy_bench.py --backend configured --confirm`，用你的密钥，费用由你承担。
- 金丝雀是一份有限的名单，不是证明：一条很窄的 allow（例如只放行 `~/dev/shared/**` 的读）不会碰到它们。放宽方向的安全主要靠三点：只能新增规则、最严者胜、allow 规则的语法限制。
- 回放是近似（见上）。
- 靠子命令运行代码的程序（修订 47 起由 `allow-runs-code` 拒绝）：拒绝的依据是一张有限的表加上解析器对 `程序 子命令` 的判断，不是证明：`gh extension`、`gh alias set --shell`、`brew` 的外部命令这类不在表里的，照旧没有结论。规则的子命令只有一个词，同名的分不开，所以整个被拒绝：`git bisect`（`start` 与 `run 命令`）、`podman machine`（`list` 与 `ssh`）、`create`（`docker network create` 与 `docker create`）、`update`、`install`。`gem`、`conda`、`mamba`、`pipenv` 的程序名本身被当成运行代码，任何 allow 都被拒绝。
- 点名了无害子命令的 allow 之后还能做什么（修订 48）：子命令之前的选项可以让同一个子命令做别的事，所以解析器把这些写法判成"灰色"，allow 规则从不匹配灰色的动作，会照常问你。这包括：`docker`、`podman`、包管理器在子命令之前出现解析器不认识的选项（`podman --runroot …`）；`git -c 键=值` 里不在无害名单上的键（`color.*`、`user.name`、`core.quotepath` 等少数几个除外）；`git -C 目录`、`--git-dir`、`--work-tree`；`git grep -O`；会运行命令的 git 长选项的任何缩写。代价是 `git -c http.proxy=… fetch`、`git -C 子目录 status` 这类无害的写法也不会被你的 allow 放行。
- 修订 49 接着堵了同一类里剩下的写法，都判成灰色：
  - `git --bare`（和 `--git-dir=.` 是一回事）。
  - `docker`、`podman`、包管理器在子命令之前带着值的任何选项：`docker -H tcp://别的主机 images`、`docker --context 名 ps`、`podman --url=… images`、`dnf --setopt=… list`、`pip --index-url=… list`。值本身就能把无害的子命令引到别处。
  - 包管理器和 `podman` 的一份"会换服务器、配置文件、解释器或辅助程序"的选项，写在子命令之后也算：`dnf list --setopt=…`、`apt list -o …`、`pip list --index-url=…`、`npm ls --userconfig=…`、`podman images --url=…`。名单见规格 §8.1 检查 5，是按各程序的文档列的，列不全。
  - 命令前缀里给这些程序换配置的环境变量：`DOCKER_HOST=… docker images`、`CONTAINERS_CONF=… podman info`、`APT_CONFIG=…`、`PIP_INDEX_URL=…`、`NPM_CONFIG_…`、`UV_…`、`CARGO_…` 等前缀。
  - 代价：`docker --log-level=debug ps`、`docker compose -f compose.dev.yml ps`、`dnf --releasever=40 list`、`npm --prefix web ls`、`CARGO_TERM_COLOR=always cargo tree` 这类无害的写法也不会被你的 allow 放行，会照常问你。
  - `git -c pager.<命令>=false`（以及 `no`、`off`、`0`、空值）只是关掉分页，修订 49 起不再算点名程序。`--config-env=pager.<命令>=<名字>` 的值来自环境变量，看不到，仍然是灰色（修订 50）。
- 修订 50（修订 49 的复审）补了几处修订 49 没堵到的：
  - 子命令前面加 `--` 不再绕开"子命令之前带值的选项"：`npm -C web -- view x`、`dnf --enablerepo=x -- list` 是灰色。
  - 名单按你写下来的词比，不怕前面的选项把它"吃"掉：`pip list --isolated --index-url=…`、`npm view x --tag --registry=…` 是灰色。npm 的单横线写法（`-registry=…`）、`-C`、`--@作用域:registry=…`，pnpm 的 `--dir`、yarn 的 `--cwd` 也算。
  - `python -m pip …` 里 pip 自己的选项和 `pip …` 一样判（修订 51 起也认 `--check-hash-based-pycs 值`）。点名 `pip` 的规则管不到 `python -m pip`：那个程序是 `python`。
  - Windows 上 `USERPROFILE`、`APPDATA`、`LOCALAPPDATA`、`HOMEDRIVE`、`HOMEPATH` 和 `HOME` 一样是灰色；`RUSTC`、`RUSTC_WRAPPER` 这类给 cargo 换编译器的变量也是。
  - 写在 `git` 前面的 `GIT_*` 环境变量，只有作者、提交者、锁、提示一类无害的才不影响判决，别的都是灰色（`git-env-unlisted`）。`GIT_TEST_FSMONITOR` 会让 git 运行它的值；`GIT_REDIRECT_STDOUT` 让 Git for Windows 把输出写到那个路径，所以它按写这个路径判，写受保护的文件会被拒绝。代价：`GIT_SSL_NO_VERIFY=1 git fetch` 这类名单外的写法不会被你的 allow 放行。
  - 修订 51（修订 50 的复审）又补了几处，都判成灰色：
    - 程序会当成自己参数读的环境变量（`GREP_OPTIONS`、`TAR_OPTIONS`、`GZIP`、`XZ_OPT` 等），不论写在哪个程序前面，也不论用前缀还是 `export`：Git Bash 带的 grep 3.0 实测会读 `GREP_OPTIONS` 里点名的文件。这些不送审。
    - 命令前缀里值带展开的变量（`GIT_ADVICE="$TOKEN" git status`、`TIME_STYLE="+$TOKEN" ls -l`）：程序会把值打印出来，和 `echo "$TOKEN"` 一样。只有 `~` 的不算。
    - `export`、`declare -x`、单独的赋值（`set -a` 之后）写的 `GIT_REDIRECT_*` 也按读写的路径判，写受保护的文件会被拒绝；PowerShell 的 `Set-Item Env:…` 一类和 `cmd /c "set …"` 不送审。（修订 52 更正：`printf -v`、`declare -n`、赋值之后再 `cd`、分几句拼出来的值，路径记不准，是问而不是拒绝，也不送审。）
    - pip、podman 把紧跟在带值选项后面的 `--` 当成值；npm 的 `-lC` 按字母读；uv 的 `-i`、`--trusted-host`；`RUSTUP_TOOLCHAIN`、`RUSTFLAGS` 一类。
  - 修订 52（修订 51 的复审）：
    - **命令前缀只认一份无害名单。** 按名字补的名单每次复审都漏：这次又量到 `POSIXLY_CORRECT`（GNU grep、head 在第一个操作数处停止读选项，`POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging` 读的是那个 `.env`，原来默认策略就放行）、`TAPE`、`LESSKEYIN`、`RUSTUP_FORCE_ARG0`、`ZIP`。现在 Bash 的命令前缀（`名字=值 程序`，以及 `env`、`sudo`、`time` 后面的赋值）里，只有 `CI`、`NO_COLOR`、`FORCE_COLOR`、`TERM`、`COLUMNS`、`LANG`、`LC_*`、`TZ`、`PYTHONUTF8`、`PYTHONUNBUFFERED` 这一类（值要像一个普通的词，不能是路径），和 `git` 前面的作者、提交者一类，不影响判决；别的都是灰色（`env-unlisted`）。代价：你自己的 allow 不再放行 `NODE_ENV=production npm ls`、`RUST_BACKTRACE=1 cargo tree`、`GREP_COLOR=… grep …` 这类写法，会照常问你。
    - `time NAME=值 程序` 和 `env "NAME=值" 程序`（名字加了引号）里的赋值，原来被读成了程序名，对赋值的检查都没做；现在和普通的前缀一样判。
    - **按文字的检查。** 命令全文里出现 `GIT_REDIRECT_…`、`GREP_OPTIONS`、`LD_PRELOAD`、`NODE_OPTIONS` 这类变量名（程序会当参数读的、会运行代码的）时，配置了后端也不送审，直接问你。设变量的写法认不全（`printf -v`、`${名字:=值}`、cmd 的 `@set`、PowerShell 的 `Environment::`……），按文字接住它们。判决不变。代价：提交说明、搜索文字里出现这些名字时也直接问。名字里没有下划线的（`GZIP`、`PATH`、`MORE`）只认全大写。
    - npm 去掉前面所有的横线再认名字（`---prefix`、`--C=`）；uv、pip 的 `-f`（`--find-links`）；缩写一个字母就算（`pip list --k` 就是 `--keyring-provider`）。
    - `python 脚本 -m pip …` 运行的是那个脚本，按读那个文件判（原来当成了 `pip`）。
    - `uv run`、`uvx` 合写的短选项（`-qp 3.12`、`-qq`）按字母读，里面的命令照样单独判。
    - `cargo +<目录>`（rustup 运行那个目录下的 cargo）判成灰色。
    - PowerShell 里括号括起来的单个常量路径（`("C:\…\.profile")`）按那个路径判，写受保护的文件会被拒绝。
  - 修订 53（修订 52 的复审）：
    - **修订 52 带来的两处回退修了。** PowerShell 把弯引号（‘ ’ “ ” 等七个）也当引号，括号里有它们时不再当成一个常量路径，`Remove-Item -Recurse -Force ('q’ -replace ‘q’, ‘D:\')` 回到拒绝。`uv run -s 文件`（`--script`、`-qs`）把那个文件当 Python 运行，现在按 `python 文件` 判；`uv run`、`pipx run` 后面不带目录的那个词也按读文件记，`uv run -qq .env.production` 回到拒绝。
    - **语言环境变量的值只认 `C`、`POSIX` 和 UTF-8 的。** Git Bash 的程序按语言环境的字符集把参数的字节读成文件名：你有一条拒绝 `**/茅*` 的规则时，`LC_ALL=zh_CN.GBK cat 'é.txt'` 读到的正是 `茅.txt`，原来放行。现在 `LANG`、`LC_*` 的值是 `C`、`POSIX`、`名字.UTF-8`（`.utf8`）才不影响判决，别的值灰色。默认策略保护的名字都是 ASCII，这条只关系到你自己写的带非 ASCII 字符的规则。代价：`LC_ALL=en_US ls`、`LANG=zh_CN.GBK git log` 要问。
    - **POSIX 模式加 allexport。** bash 在 POSIX 模式下自己设 `POSIXLY_CORRECT`，开着 `allexport` 时把它导出，行里不出现这个名字：`set -a; set -o posix; grep -h . README.md -e .env.production`、`sh -a -c '…'`、`bash --posix -a -c '…'`。一行里两样都打开时灰色（`posix-mode-exported`），配置了后端也不送审。只打开一样不算。
    - `time time 名字=值 程序`、`time K=* 名字=值 程序`、管道右边 `{ time 名字=值 程序; }` 里的赋值，和 `env`、`sudo` 后面名字不合法的 `A-B=1`、`A.B=1`，原来被读成程序名，后面的命令没有被判；现在都按赋值读，后面的命令照常判（`env A.B=1 boundkeep mode audit-only` 是拒绝）。名字不合法的不在无害名单里，所以这一行灰色。
    - `python ~/.ssh/id_ed25519 -m pip list`、`python -X$PWD 脚本 -m pip list` 运行的是那个脚本，按读那个文件判。`uv -q run 命令`（选项写在 `run` 之前）照样剥掉运行器。
    - **按文字的检查认得更全。** 用引号或反斜杠断开的变量名（`GIT_REDI''RECT_STDOUT`）、紧贴选项的名字（`printf -vGIT_REDIRECT_STDOUT`）、PowerShell 里拼出来的 `Env:` 路径（`Set-Item -Path ('env:LD_PRE' + 'LOAD') …`）现在也不送审。
    - 命令前缀里的 `名字+=值` 后面有程序时灰色（`TZ=. TZ+=./x ls -l` 原来放行）；npm 的 `--no-script-shell 值` 和 `--script-shell 值` 一样判；`rustc +<目录>`、`rustfmt +<目录>` 和 `cargo +<目录>` 一样判；`GIT_NO_LAZY_FETCH` 不再算 git 的无害变量。
    - `shadowed` 警告在只盖住一部分测试时，先说规则命中几条测试，再说在哪几条、哪台假机器上被盖住。
  - 修订 54（修订 53 的复审查到修订 53 自己带来的回退）：
    - **`env`、`sudo` 后面的赋值。** bash 先展开花括号、通配符和变量，再把词交给 `env`：`env {FOO=1,cat} .env.staging` 运行的是 `cat .env.staging`。修订 53 把 `{FOO=1,cat}` 整个当成赋值，后面的文件成了"程序"，由拒绝变成了问。现在 `=` 之前有 `{`、`*`、`?`、`[`、`$` 或反引号时，两种读法都算：照旧当赋值，后面的词另按读文件记。
    - **`uv run`、`pipx run` 后面的那个词**带通配符、花括号或变量时也按读文件记（`uv -q run .env.staging.p[y]` 回到拒绝，`uv run .env.loca?` 也成了拒绝）；是空字符串时不记；是 `http://`、`https://` 的网址时按联网判（问）。
    - **运行器自己的选项点名的文件和目录按路径判**，写在 `run` 前后都一样：`uv --directory ~/.aws run cat credentials`、`uv run --env-file .env.staging pytest`、`uvx -c .env.staging ruff`、`poetry -C ~/.ssh run pytest` 是拒绝。代价：`uv run --env-file .env pytest` 由问变成拒绝，没法当场批准（`cat .env`、`docker run --env-file .env 镜像` 本来就是拒绝）；要这样用，得在你自己的策略里把那个文件名从受保护的名字里放出来。
    - **PowerShell 括号里的弯引号**只有和字符串同一类的才结束它：`Get-Content ("notes\D’Arcy\.env")` 回到拒绝（修订 53 把任何弯引号都当成结束，这一行成了灰色）。
    - 语言环境的值只按 ASCII 比（`LC_ALL=poſix` 不再放行）；Python 3 没有的 `-Q` 选项让这一行灰色，点名 `python` 子命令的规则不放行它。
  - 修订 55（修订 54 的复审：修订 54 只接住了复审举的那几个例子）：
    - **`env`、`sudo` 后面可能被 bash 拆开的赋值**现在真的按两种读法判：照旧当赋值；另外从这个词起当成一条命令，这个词是不确定的程序，后面的词是它的参数（修订 52 的读法）。所以 `env {K=v,tee} .claude/settings.json`、`env {K=v,sort} -o.claude/settings.json notes.txt`、`bash -O extglob -c 'env @(=|c)at .env.staging'`、`env Q.R=2${IFS}head .env.production` 回到拒绝；`env -u HOME {K=v,dd} if=.env.production of=copy.txt` 不再送审。这类行多一个动作，点名程序的规则对那个动作不起作用。
    - **运行器选项的值带 `://` 的也按路径判**：Windows 上 `C://Users/…` 是路径，`uv --directory C://Users/testuser/.aws run cat credentials` 是拒绝。PowerShell 里这些值按交给 uv 的参数判，不按 PowerShell 的提供程序：`uv --config-file=variable:y\..\.env.production run pytest` 是拒绝。
    - **PowerShell 的 cmdlet 参数里，盘符加两个斜杠（`C://…`）是路径**，不是网址：`Get-Content C://Users/testuser/.aws/credentials` 由问变成拒绝。
    - **PowerShell 括号里的字符串，同一类的两个引号连写是一个引号**：`Get-Content ('notes\D’’Arcy\.env')` 回到拒绝。
    - **uv 去取的网址的别的写法**按联网判（问）：`uv run -s https://…`、`uv run --script https://…`、`uv run https:/…`（一个斜杠）、`uv run https:\\…`。
  - 另一面：只对接受缩写的程序（npm、pip、dnf、conda……）按前缀比；`uv sync --extra dev`、`npm ls --global`、`dnf list --repo x`、`conda list -c` 不再被当成名单里某个选项的缩写。
- **没有堵的：`cd` 进一个长得像仓库的目录再跑 git。** git 把任何有 `HEAD`、`config`、`objects/`、`refs/` 的目录当成仓库，在里面跑 `git status`、`git show` 会运行那个 `config` 点名的程序。这样的目录可以由默认策略放行的几步在项目里建出来（`mkdir`、写两个文件、`cd`），也可能是克隆下来的仓库里本来就有的；读过不可信内容之后也一样放行。实测 git 自己的设置能拦住：

  ```
  git config --global safe.bareRepository explicit
  ```

  `boundkeep doctor` 会检查它（`git-bare-repository` 一项），没设就警告。修订 51 起它只在一个不在任何仓库里的空目录问一次 git（git 判断仓库时读的配置不看 `gitdir:` 条件引入，在家目录里问只会多出误报），去掉 `GIT_CONFIG`、`GIT_DIR` 这类把 git 指到别处的变量，也看环境变量给的值（`GIT_CONFIG_PARAMETERS`），并按原样比（`Explicit` 不算）。`doctor` 运行 `git`、`claude` 时用一个空目录，不在当前目录里找程序。修订 52 起它自己按 PATH 找程序（Python 3.11 的查找总是先看当前目录），按 cmd 的读法拆 PATH（引号里的 `;` 不拆），子进程的 PATH 只留绝对路径；临时目录的路径带 `;` 时不问 git，只作说明。修订 53 起，要运行的 `claude`、`git` 是 `.cmd` 或 `.bat` 时，它自己启动 cmd 并把路径放在一个环境变量里交过去：原来路径里有 `;`、`,`、`=`、`(`、`&` 时 cmd 把它拆开，运行的是旁边另一个文件，报出来的版本也是那个文件的。设了之后 git 仍然使用名为 `.git` 的嵌套目录，建这种目录的写默认策略都会问。设了之后，你自己在裸仓库目录里直接跑 git 时要加 `--git-dir=.`。boundkeep 不替你改 git 的配置。
- `allow-network` 查不出的联网写法（修订 49 列出）：规则的子命令只有一个词，后面的词才决定联网的查不出来，点名这些子命令的 allow 之后，右边的写法由它放行：`docker` / `podman` 的 `inspect`、`rm`（`docker manifest inspect 镜像` 会问仓库）、`git remote`（`git remote update`）、`git archive`（`--remote=`）、`brew create 网址`、`gh config list --hostname 主机`；解析器不认作联网的 `tar cf 用户@主机:/x.tar .`、`systemctl -H 用户@主机 status` 也是。默认策略自己的联网规则会问其中带联网标记的那些；没有这些规则的策略要自己留意。修订 50 补上：`openssl x509`、`openssl crl` 的 `-in 网址` 会去连那个地址（实测），解析器不认作联网；`openssl` 的 `-engine`、`-provider` 加载一个库；`rsync` 的 `RSYNC_RSH`、`RSYNC_CONNECT_PROG`、`RSYNC_PROXY` 不是灰色；`git fetch --recurse-submodules` 的子模块地址来自 `.gitmodules`，`domain_in` 看不到。`git request-pull`、`git maintenance` 修订 50 起算联网，点名它们的 allow 要 `domain_in`；`rsync` 的规则写了 `subcommand` 也要。
- 没有子命令、靠选项运行命令的程序（`split --filter=`、`man -P`、`zip -TT`）：放行整个程序的 allow 得不到结论。别为这类程序写不带 `flags_none` 的 allow。构建与包管理工具（`npm`、`uv`、`poetry`、`cargo`……）不在这里查：它们照旧只给警告、要两条配套的 ask 规则，可它们有的子命令也能运行任意命令（`uv run`、`poetry run`、`npm exec`），新会话里放行它们的 allow 就放行这些命令。
- `ruff`、`black`、`isort` 被当成"运行任意代码"的程序，放行它们的提议会被拒绝，虽然默认策略在受信任项目里放行它们。偏严，不危险。
- 2026-11-26 之前安装的策略文件里，`deny-boundkeep-state-commands` 还没有 `policy` 这个子命令，这时 agent 的 `boundkeep policy …` 调用不会被策略拒绝，只靠命令自己在 Claude Code 的进程里拒绝运行（agent 能清掉那两个环境变量，所以这一道可以绕过）。用 `boundkeep init --reset-policy` 换成新的默认策略，或者自己把 `policy` 加进那条规则的 `subcommand` 列表。
