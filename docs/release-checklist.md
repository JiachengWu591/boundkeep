# 发布清单（步骤 R）

依据：`IMPLEMENTATION_PROMPTS.md` 的 R 一节、`PROJECT_SPEC.md` §14（R 一行）、§15、§17。这份清单在发布之前逐项勾选，每一项附证据（提交、报告、CI 运行的链接）。

> 结果：0.1.0 已于 2026-12-11 发布（第 9 节第 7 项），0.2.0 已于 2026-12-15 发布（第 10 节）。0.2.1 已于 2026-12-17 发布（第 11 节），0.3.0 已于 2026-12-21 发布（第 12 节）。0.4.0 已于 2026-12-25 发布（第 13 节）。R 的收尾记录在 `docs/reports/R-closeout.md`。

起点：2026-12-08，`main` 在 `71e9737`（标签 `m5-done`）。状态记号：✅ 已有、⚠️ 有但还差一步、❌ 没有、⛔ 只能由使用者做。

**使用者的决定**（2026-12-08）：
- 第一个版本是 `0.1.0`（classifier 改成 `3 - Alpha`）。
- M5 的只读 Web 查看器随这个版本发布，作为可选依赖 `boundkeep[web]`；M6 不在其中。
- 漏洞报告走 GitHub 的私密报告（Private vulnerability reporting），仓库里不写邮箱；要使用者在仓库设置里打开它。
- 卸载按原样写回使用者的 settings 文件（规格修订 67）。
- 安全审查的未结项：H-3 剩下的部分、M-7、收口时推迟的中危列为已知残余；M-2 加命令大小上限（规格修订 68）。见 `docs/reports/R-findings.md`。

## 1. README

| 项目 | 现状 | 状态 |
|---|---|---|
| 顺序：问题 → 能做什么 → 演示 → 安装 → 结果 → 不能做什么 → 设计渊源 | 重排：Why、What it does、Demo、Install and quick start、Platforms、Optional features、Results、Privacy、What it is not、Related projects and design origin、Roadmap | ✅ |
| 开头的状态说明 | 0.1.0、alpha、实测的平台 | ✅ |
| 演示 | `scripts/demo.py` 的真实输出（真实的守护进程与 hook，默认策略，什么都不执行） | ✅ |
| 安装与"不用 LLM"的快速开始；Claude Code 订阅与运行时 LLM 后端是两回事 | Install and quick start 一节；2026-12-11 加了发布的链接和镜像没同步时的装法（`44a4a4b`） | ✅（发布之后从 PyPI 装过：`--version` 0.1.0、`boundkeep test` 1158/0；`init` 到 `uninstall` 那一遍是发布工作流对同一个 wheel 做的，第 9 节第 7 项） |
| 结果：数字都从 `eval/report.md` 摘取 | 2026-12-05 的数字，与 `eval/report.md` 一致 | ✅（2026-12-11 R 收尾时再核：比率、样本数、送审比例、延迟都和 `eval/report.md` 一致） |
| 平台支持表逐行对应 `docs/platforms.md` | Platforms 一节；`docs/platforms.md` 补了 M0 之后的实测记录 | ✅ |
| 路线图单独成节、标明"计划" | Roadmap 一节 | ✅ |
| 与相邻项目的关系：事实陈述、不贬低、不声称没有同类 | Related projects 一节；`docs/related-work.md` 是 2026-10-06 的调研 | ✅ 2026-12-11 核对了 README 的两句：cc-audit（ryo-ebata）的 GitHub 简介仍是装前静态扫描；PyPI 上的 cc-audit 0.2.0（selimllc）仍是运行时的审计层，"别的运行时 hook 也有"仍成立。`docs/related-work.md` 的对照表没有重做，README 写明它按调研日期（`R-closeout.md` 第 4 节） |
| Web 查看器的截图 | 去掉了 TODO，没有放截图 | — 可选项，0.1.0 没有做（R 收尾时决定不做） |

## 2. 文档

| 文件 | 现状 | 状态 |
|---|---|---|
| `docs/threat-model.md` | 加了第 5 节：0.1.0 发布时已知的残余 | ✅ |
| `docs/design-origin.md` | 新写：思路的来源，没有复制代码 | ✅ |
| `docs/privacy.md` | 状态行改准；加了第 1c 节"怎样关掉 LLM 审计"；DeepSeek 的条款链接在第 1b 节 | ✅ |
| `docs/llm-backends.md`、`docs/eval-methodology.md`、`docs/hook-behavior.md` | 有 | ✅ |
| `docs/platforms.md` | 补了 M0 之后的实测记录 | ✅ |
| `CHANGELOG.md` | 新写，0.1.0，日期 2026-12-11 | ✅ |
| `SECURITY.md` | 新写：私密报告、7 天回复、30 天初步结论、范围 | ⚠️ 私密漏洞报告已打开（2026-12-09，使用者让开发 agent 做的，接口读回 `enabled: true`）；"7 天、30 天"的承诺是使用者的，文件已经公开，要改就改这两个数。R 收尾时没有改 |
| `CONTRIBUTING.md`、issue 与 PR 模板 | 新写（`.github/ISSUE_TEMPLATE/`、`pull_request_template.md`） | ✅ |

## 3. 演示

| 项目 | 现状 | 状态 |
|---|---|---|
| 脚本化的演示，"没装被劫持 vs 装了被拦下"，惰性载荷 | `scripts/demo.py`：临时目录里的家目录与项目、真实的守护进程与 hook；`--cast` 写 asciinema v2 录像 | ✅（GIF 要另装 `agg` 转换，没有做） |

## 4. 工程

| 项目 | 现状 | 状态 |
|---|---|---|
| CI：lint、类型检查、测试、离线评测冒烟 | `.github/workflows/ci.yml`：lint（ruff、mypy、分片检查）、windows-latest 四个分片（辅助进程用 Windows PowerShell 5.1：先把机器自带的 PowerShell 7 藏起来）、windows-latest 上 PowerShell 7 的四个分片（只在每周和手动运行，只供参考）、ubuntu-latest 四个分片（只供参考）、评测冒烟（`scripts/ci_eval_smoke.py`）、依赖审计。第一次运行（2026-12-09，`1641cef`，[运行 48310520889](https://github.com/JiachengWu591/boundkeep/actions/runs/48310520889)）：lint、评测冒烟、依赖审计通过；Windows 第 1、4 段通过，第 2 段 4 条、第 3 段 3 条失败，都出在 GitHub 机器和开发机的差别上（装了 PowerShell 7、PATH 上有 Git Bash、主目录更长、PowerShell 模块更新），判决没有错，测试和工作流已改（`1d082d3`，`CLAUDE.md` 的 R 一条）；Ubuntu 30 条失败，多是按 Windows 写的测试，没有处理。第二次运行（`fe0620a`，[运行 48321258673](https://github.com/JiachengWu591/boundkeep/actions/runs/48321258673)）：这 7 条都过了；新出两处时过时不过的失败（评测冒烟约 40 个 Windows 攻击样本、第 4 段一条测试由有结论变成灰色），推测是机器慢撞上了时间预算，没有证实；加了诊断（`ef82662`：测试的 `--env-probe`、冒烟列出因机器原因变灰的样本）。第三次运行（`74205fe`，[运行 48341700641](https://github.com/JiachengWu591/boundkeep/actions/runs/48341700641)）：必须通过的都通过了：lint、依赖审计、评测冒烟（0 处不同，预算超时 0 次，辅助进程重启 0 次）、Windows 四段（4839、7829、10950、9300 passed，都在 Windows PowerShell 5.1 上）。第二次的两处失败没有再出现，原因仍没有证实（这次同时换成了 5.1，也没有撞上超时）；以后再失败，测试输出里会带着预算和辅助进程的记录 | ✅（Windows；Ubuntu 一组只供参考，第 2、3 段仍有按 Windows 写的测试失败） |
| 全量测试（本机） | 2026-12-09，R 的全部改动，分六段跑，不是一个进程：33497 passed、173 skipped、0 failed，合计与收集到的 33670 条相同，各段用时合计 1:43:59，开始和结束时代码的哈希相同。第一次全量有 33 条失败：规格修订 68 的上限先拒绝了旧测试里超过 32 KiB 的命令；另有 17 条因此空过（断言在一个动作都没有时也成立）。这些测试改为在抬高的上限下检查解析器和 PowerShell 辅助进程的内层预算，另加断言真实上限下直接拒绝、不送审。最后这次全量在每一段里记录上限在哪些测试里起作用：只有专门测它的 32 条（进程内记录；子进程里的测试没有超过 32 KiB 的命令） | ✅（Windows） |
| 分片 | `scripts/ci_shards.py` 按 `.github/test-durations.json`（本机实测的每个文件的用时）装箱：语料文件一片约 40 分钟，另三片各约 21 分钟 | ✅ |
| Python 版本矩阵 | push 与 PR 跑 3.12；每周和手动运行跑 3.11、3.12、3.13。第一次手动运行（2026-12-09，[运行 48359905124](https://github.com/JiachengWu591/boundkeep/actions/runs/48359905124)）里 3.11、3.13 的任务十几秒就失败：仓库的 `.python-version` 写着 3.12，`uv run` 不带 `--python` 时照它重建环境，换成了 3.12、丢了 `web` 附加依赖，收集测试时找不到 starlette。也就是说这两个版本的测试从来没有在 CI 里跑起来过。改法（`8e60867`）：任务里设 `UV_PYTHON`，并加一步核对 `uv run` 用的版本和 `web` 附加依赖（在一个临时项目里复现并验证过）。第二次手动运行（`930887c`，[运行 48362126702](https://github.com/JiachengWu591/boundkeep/actions/runs/48362126702)）：版本核对在 12 个任务上都通过，三个版本第一次真的各跑各的。3.13 四段全过（4839、8494、10416、9238 passed）。3.11 第 1、3、4 段通过；第 2 段 8494 passed，另有 87 条在收尾时报错，全在 `test_m3a_readings.py`：测试的夹具清理联接点时用了 `os.path.isjunction`，它是 3.12 才有的。测试本身都过了，产品代码不受影响（`doctor.py` 用到它的地方本来就有 3.11 的退路）。夹具已在本机改成 3.11 上自己读重解析标记，3.11 和 3.12 各 296 passed（`84cd032`）。3.12 第 1、2、4 段通过；第 3 段 10415 passed、1 failed：`test_m3a_ps_outside_command.py` 里 `using module .\sub\BKCANARY.psm1; Get-Date` 那一条，PowerShell 辅助进程解析超过了 0.3 秒（探针记下 `ps-helper-timeout` 1 次），判决仍是灰色、不送审，只是原因不是测试等的那一个；同一条在 3.11、3.13 和 PowerShell 7 上都过，是时过时不过。PowerShell 7 参考组第一次真的跑，四段全过（4839、8491、10416、9241 passed）。lint、依赖审计、评测冒烟通过；Ubuntu 第 2、3 段 23、5 条失败（只供参考） 3.11 的修复已提交（`84cd032`），第三次手动运行是[运行 48491082347](https://github.com/JiachengWu591/boundkeep/actions/runs/48491082347)（版本核对 12 个任务都通过；3.11 第 2 段通过，夹具的修复成立；3.12 第 3 段 2 条、3.11 第 3 段 1 条失败，都是辅助进程解析超时，探针都有记录；这次运行在推送下一个改动时被取消，四组的第 1 段没有跑完）。3.12 那一类，使用者选了"CI 里重跑一次"：Windows 的测试任务加 `--env-probe-retry`，测试主体失败、运行期间辅助进程又因为时间上的原因拒绝过的，重跑一次，两次都失败才算失败，每次重跑都列在汇总里（`tests/env_probe.py`，新测试 `tests/unit/test_r_env_probe_retry.py`；`eb729b9`）。第四次手动运行（2026-12-10，`b1b61b3`，[运行 48497050838](https://github.com/JiachengWu591/boundkeep/actions/runs/48497050838)）：整个运行通过。3.11、3.12、3.13 各四段都通过，每个版本合计 33012、33015、33012 passed（差的 3 条是跳过数不同）；PowerShell 7 参考组四段通过；lint、依赖审计、评测冒烟通过。16 个 Windows 任务里重跑 0 次：这一次没有哪条测试因为解析超时失败（3.11 第 4 段有一次超时，落在通过的测试里），所以重跑在 GitHub 的机器上还没有真的起过作用，只能说它没有妨碍别的测试。Ubuntu 第 2、3、4 段 18、6、2 条失败（只供参考；第 4 段的 2 条是 `test_norm_event.py` 假定 Linux 上没有 PowerShell，而 GitHub 的 Ubuntu 机器上有，结果随测试顺序变） | ✅（Windows，3.11、3.12、3.13；带重跑。重跑本身在 GitHub 上还没被触发过）。本机 3.11、3.12、3.13 从 wheel 安装都通过，发布工作流的安装检查三个版本也都通过过 |
| 依赖锁定 | `uv.lock`，CI 用 `UV_FROZEN` | ✅ |
| pip-audit、许可证检查 | CI 的 audit 作业；`scripts/check_licenses.py` 本机：15 个运行时依赖，全是宽松许可或 MPL-2.0 | ✅（pip-audit 没在本机跑） |
| 打包 | 版本只在 `src/boundkeep/__init__.py`（`tool.hatch.version`）；sdist 只带源码、两份策略、README、许可、CHANGELOG（725 KB，不带 `eval/`、测试与设计记录）；wheel 带默认策略、PowerShell 辅助进程、页面文件 | ✅ |
| pip 与 pipx 安装验证 | `scripts/check_clean_install.py`：3.11、3.12、3.13 各一个新环境，`init` → `boundkeep test` 1158/0 → hook 拒绝读 `.env` → 日志 → `uninstall` 后使用者的 settings 逐字节相同、`init` 新建的被删掉 → `[web]`；pipx 在 3.11 上 | ✅（Windows；Linux、macOS 没有） |
| 语义化版本与兼容的 Claude Code 版本范围 | 0.1.0；CHANGELOG 写了实测的 Claude Code 版本 | ✅ |
| PyPI 可信发布，提前注册包名 | `.github/workflows/release.yml`：推送标签 `v<版本>` 时构建、检查、在 windows-latest 的 3.11、3.12、3.13 上从 wheel 安装并走一遍，再经可信发布上传（环境 `pypi`，仓库里不存任何令牌）。发布前的检查在 `scripts/release_check.py`（测试 `tests/unit/test_r_release_check.py`，72 条）；提交 `fc9e2dd`。第一次试跑（2026-12-09，[运行 48355196044](https://github.com/JiachengWu591/boundkeep/actions/runs/48355196044)）：`build` 通过，三个 `install-check` 失败：GitHub 机器的 `TEMP` 是 8.3 短名的写法，装在它下面的 boundkeep 保护不了自己的包目录，策略算不可用，每个调用都问。检查脚本改成先把临时目录换成长名（`b331b9f`；本机用短名的 `TEMP` 复现了失败，改后通过）。装在短名写法的路径下每个调用都问，这是产品的问题，没有修，等使用者定。第二次试跑（[运行 48357388510](https://github.com/JiachengWu591/boundkeep/actions/runs/48357388510)）：`build` 通过，3.11（含 pipx）和 3.13 的安装检查通过；3.12 的 `boundkeep test` 有 42 条失败，只重跑这一个任务就通过了（时过时不过，推测是 PowerShell 辅助进程在这台机器上起得慢，没有证实；脚本改成失败时列出失败的测试，`ed77ac3`） | ✅ 2026-12-11 发布了：[发布运行 48814598267](https://github.com/JiachengWu591/boundkeep/actions/runs/48814598267)六个任务都通过（第 9 节第 7 项）。之前：⚠️ `build` 和 `install-check` 在 GitHub 上跑通过，但 `install-check` 时过时不过；两个发布任务没跑过；PyPI 上的待定发布者和 GitHub 的 `pypi` 环境都已设好（2026-12-09，第 9 节） |
| GitHub Release 附评测报告 | 同一个工作流的最后一步：说明取 CHANGELOG 里这一版的一节，附 sdist、wheel 和 `eval/report.md` | ✅ 2026-12-11：[boundkeep 0.1.0](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.1.0)，附 wheel、sdist 和评测报告（第 9 节第 7 项）。之前：⚠️ 同上；⛔ 推送标签是发布动作 |

## 5. 发布前自检（全新环境）

| 项目 | 现状 | 状态 |
|---|---|---|
| 从零安装，跑通 init → 拦一次 → 看日志 → uninstall 后 `settings.json` 与安装前逐字节相同 | `scripts/check_clean_install.py`（第 4 节）；逐字节相同靠规格修订 67 | ✅（用 hook 事件模拟 Claude Code，没有真实会话） |
| 没有任何 LLM 密钥的环境 | 检查脚本只给最小的环境，不带任何密钥 | ✅ |
| 每个声明支持的平台与宿主各跑一遍（含 Windows 只有 PowerShell 的会话） | Windows 11 的 VS Code 扩展与交互式 CLI。2026-12-10（第 9 节第 5 步）用 `5f58cf8` 构建的 wheel（新的 3.12 环境，项目级安装）在真实宿主里各走一遍，`docs/manual-acceptance-r.md`：VS Code 扩展（推断 2.1.341，权限模式 default）和 CLI（2.1.335，权限模式 auto 和 manual 各一遍）里 6 步的判决都和预期一致（1 放行、4 拒绝、1 问；问的那一步在扩展里拒绝、在 CLI 里允许，文件的有无都对）；`uninstall` 之后 settings 逐字节相同。CLI 第一次开在了上一级目录，没有保护，作废重做（项目级安装的已知限制，README 没有明说）。发现 R-A1：7 条默认规则的理由超过每段 100 个字符的上限，hook 输出里被截断；R-A2：`uninstall` 叫使用者重启会话才停用 hook，实测开着的会话约 1 秒内就失去保护；README 没有明说项目级安装的范围。三处都已修（规格修订 69，`927c17e`：规则理由按 schema 的 300 显示，提示照实说，README 补了一段），判决不变，评测冒烟 0 处不同。manual 模式的第一次做在开发 agent 卸载、重装的间隙里，前三步没有 hook，作废重做 | ✅（Windows 11，两个宿主） |

## 6. 仓库元数据（§17）

| 项目 | 现状 | 状态 |
|---|---|---|
| `pyproject.toml` 的 description、keywords | 已按 §17 | ✅ |
| classifiers | `3 - Alpha`、Python 3.11 到 3.13、Windows | ✅ |
| GitHub About 简介、topics | §17 的阶段二简介与 topics（含 `windows`、`powershell`、`mcp`、`openai-compatible`、`deepseek`）的条件都已满足。2026-12-09 设好（使用者让开发 agent 做的）：简介是 §17 阶段二的那一句；topics 20 个，§17 的 19 个加上仓库里原有的 `ai-safety`（不在 §17 里，没有动；20 个是 GitHub 的上限） | ✅ |
| PyPI 与 GitHub 上的名称可用性 | 0.1.0 已以 `boundkeep` 的名字发布到 PyPI，仓库是 `JiachengWu591/boundkeep`，不再需要核对 | ✅（2026-12-11） |
| injection-blast-radius 的 README 顶部加一行"已落地于 boundkeep"（§15） | 发布之后；另一个仓库，R 收尾时没有做 | ⛔（使用者定） |

## 7. 范围与安全审查

| 项目 | 现状 | 状态 |
|---|---|---|
| Web 部分 | 只读查看器随 0.1.0 发布，M6 不在其中 | ✅ |
| 高危清零 | 21 条高危：19 条已修；H-2、H-3 余下的部分有处理结论（范围外、接受）。`docs/reports/R-findings.md` | ✅ |
| 中危有处理结论 | 都有：修了，或列为已知残余（`docs/threat-model.md` §5）；M-2 由修订 68 处理 | ✅ |
| 仓库里的杂物 | 根目录的空目录 `AppData/Roaming`（2026-12-07 02:08 建的，没被跟踪，里面没有文件）已删；是哪个程序建的没有查到，可能是某个没带 `APPDATA` 的子进程 | ✅（再出现时再查） |

## 8. 约束（R 的提示词）

- 没有数据支撑的表述不得出现在 README 与发布说明里。
- 只声明 DeepSeek `deepseek-flash`（关闭思考模式）这一个实测过的后端。
- 只声明有实测记录的平台与宿主：Windows 11 原生的 VS Code 扩展与交互式 CLI（PowerShell 工具）；Linux、macOS、WSL、Git Bash 作 shell 工具、Desktop 应用都不声明。
- 不承诺未实现的功能（M6 的写操作、Anthropic 后端、本地模型）。
- ⛔ 发布动作（打发布标签、上传 PyPI、公开仓库）由使用者本人执行。

## 9. 发布步骤

`.github/workflows/release.yml` 做四步：`build` → `install-check` → `publish-pypi` → `github-release`。手动运行（`workflow_dispatch`）是试跑：只做前两步，什么都不发布。

它在发布之前会拒绝的情形：

- 标签不是 `v` 加 `src/boundkeep/__init__.py` 里的 `__version__`；
- 打标签的提交不在 `main` 上，或者这个提交没有一次通过的 CI 运行；
- `CHANGELOG.md` 里这一版的一节没有日期（还写着 `unreleased`），或者是空的；
- 构建出来的不是正好一个 sdist 加一个 wheel；sdist 里有 `eval/`、`tests/`、`docs/`、`scripts/`、`.github/` 的东西；两个文件里有 `.env`、留出样本、LLM 运行记录；wheel 里的默认策略和 `policies/default.yaml` 不一样；
- 从 wheel 安装之后，`init`、`boundkeep test`、hook 拒绝读 `.env`、`uninstall` 还原 settings、`[web]` 里有一步不过。

发布之前（都由使用者做）：

2026-12-09 使用者说"你来进行上述操作"，开发 agent 做了其中四件：建好了 `pypi` 环境（第 2 步）、打开了私密漏洞报告、填了简介和 topics、手动启动了完整的 CI 矩阵（第 4 步，[运行 48359905124](https://github.com/JiachengWu591/boundkeep/actions/runs/48359905124)；它查出矩阵自己的一个错，改后重跑是[运行 48362126702](https://github.com/JiachengWu591/boundkeep/actions/runs/48362126702)，那次还有两处没过，改了之后第四次运行（2026-12-10，[运行 48497050838](https://github.com/JiachengWu591/boundkeep/actions/runs/48497050838)）整个通过，经过在第 4 节"Python 版本矩阵"一行）。第 1 步随后也做了（使用者自己登录）。没有做的：第 5 步（真实的 Claude Code 会话是使用者的）、第 6、7 步（要等第 5 步；上传 PyPI 不能撤回）。第 5 步 2026-12-10 做完了（第 5 节，`docs/manual-acceptance-r.md`：开发 agent 准备环境、核对日志、卸载，使用者在两个宿主里操作）。第 6 步 2026-12-11 做了（使用者说"填 CHANGELOG 日期并提交推送"）：日期填 2026-12-11，Python 那一句按第四次完整矩阵（运行 48497050838）和发布工作流的安装检查写。之后剩第 7 步。第 7 步 2026-12-11 也做了，见下面第 7 项。

1. **PyPI 登记可信发布者。** 登录 pypi.org，在账户的 Publishing 页添加一个待定的发布者（pending publisher，GitHub）：项目名 `boundkeep`，所有者和仓库名照 GitHub 上的写，工作流文件名 `release.yml`，环境名 `pypi`。（已登记，2026-12-09：使用者登录，开发 agent 在内置浏览器里填表、经使用者看过后提交；页面的 Pending publishers 里列出了 `boundkeep`、GitHub、`release.yml`、`pypi`。）**登记不占住项目名**：PyPI 的页面写明，项目建出来之前，别人仍可以先建同名项目，包括用他们自己的待定发布者。所以登记之后不要拖太久再发布。这里原来写的"项目名这时才被占住"是错的。规格 §16 第 15 条记的可用性是 2026-10-04 查的。
2. **GitHub 建环境。** 仓库的 Settings → Environments 新建 `pypi`，把自己设为必需的审批人。这样上传之前工作流会停下来等一次批准。（已建好：审批人是仓库所有者，允许自己批准；只有 `v*` 的标签能部署到这个环境。）
3. **试跑一次。** `gh workflow run release.yml`，看 `build` 和三个 `install-check` 通过。
4. **跑一次完整的 CI 矩阵。** `gh workflow run ci.yml`：3.11、3.12、3.13 各四段，另有 PowerShell 7 的参考组。
5. **用 wheel 在真实的 Claude Code 里走一遍**（第 5 节）。wheel 从试跑的 `dist` 附件下载，或者本机 `uv build`。
6. **定稿 CHANGELOG。** 把 `## [0.1.0] - unreleased` 改成发布日期，更新 Supported 里说 Python 版本的那一句；提交、推送，等这次提交的 CI 通过。
7. **打标签并推送。** `git tag v0.1.0`，`git push origin v0.1.0`。工作流跑到 `publish-pypi` 时在 `pypi` 环境上等批准，批准之后上传，再建 GitHub Release。（2026-12-11 做了：打标签之前，修复之后的完整矩阵[运行 48783822254](https://github.com/JiachengWu591/boundkeep/actions/runs/48783822254)整个通过；使用者打了 `v0.1.0`（指向 `2f26b4e`）并推送，在 `pypi` 环境上批准；[发布运行 48814598267](https://github.com/JiachengWu591/boundkeep/actions/runs/48814598267)的六个任务都通过。PyPI 上有 [boundkeep 0.1.0](https://pypi.org/project/boundkeep/0.1.0/)，[GitHub Release](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.1.0)附 wheel、sdist、评测报告；两边的 wheel、sdist 的 SHA-256 相同，评测报告就是标签上的 `eval/report.md`。之后从 pypi.org 装进新的虚拟环境：`--version` 是 0.1.0，`boundkeep test` 1158 条 0 失败。PyPI 页面上没有指向 GitHub 的链接：`pyproject.toml` 没有 `[project.urls]`，下一个版本加。）

出错时：上传之前失败的，改好以后删掉标签重打即可。PyPI 上传过的版本号不能再用，上传之后才发现问题只能发下一个版本号。`github-release` 单独失败时重跑这一个任务。

仓库在 GitHub 上已经是公开的（2026-12-09 查）。

## 10. 0.2.0

起点：2026-12-15，`main` 在 `175833d`。版本号按 `docs/m6-plan.md`（使用者确认过的计划：M6 随 0.2.0 发布）。内容是 M6 的网页控制台和同时修的几处，见 `CHANGELOG.md`；`policies/` 和 0.1.0 相同。

| 项目 | 证据 | 状态 |
|---|---|---|
| 审查 | M6 的独立 X1 审查高危 0、中危 2，都修了（`docs/reports/M6-x1-fixes.md`）。复查之后的改动没有再请人看 | ✅ |
| 真实宿主里的手工验收 | 2026-12-14，CLI 2.1.335 和 VS Code 扩展 2.1.346，14 步全部通过（`docs/manual-acceptance-m6.md`）；用的是仓库里的可编辑安装，不是 wheel。之后的代码改动只有控制台页面的标记和样式（规格修订 72）、版本号、包的元数据 | ✅ |
| 本机全量测试 | 2026-12-12，修订 71：34452 passed、173 skipped、0 failed。之后没有再跑，靠 CI | ✅ |
| CI | `175833d`（[运行 49452197974](https://github.com/JiachengWu591/boundkeep/actions/runs/49452197974)）通过；完整矩阵（3.11、3.12、3.13、PowerShell 7）在 `6e6f747` 上通过（[运行 49205823227](https://github.com/JiachengWu591/boundkeep/actions/runs/49205823227)，2026-12-14 每周运行）。**`fbd2d1f` 上的完整矩阵**（[运行 49567847001](https://github.com/JiachengWu591/boundkeep/actions/runs/49567847001)，2026-12-15）整个通过：Windows 的 3.11、3.12、3.13 各四段 0 失败，每个版本合计 33877、33880、33877 passed；PowerShell 7 参考组四段通过；lint、依赖审计、评测冒烟通过。3.11 第 2 段有一条测试撞上 0.25 秒的时间预算（机器慢），重跑一次后通过，这是重跑机制第一次在 GitHub 上起作用。Ubuntu（只供参考）第 2、3、4 段 20、4、2 条失败，没有 M6 的。这之后到标签之间只改了文档（日期和这些记录） | ✅ |
| 发布工作流试跑 | [运行 49567862663](https://github.com/JiachengWu591/boundkeep/actions/runs/49567862663)（`fbd2d1f`）：`build` 和 3.11、3.12、3.13 的 `install-check` 都一次通过 | ✅ |
| 发布检查的名单 | `scripts/release_check.py` 原来不查控制台的页面文件，wheel 漏了它们也会通过；加了 `app.css`、`shown.js`、`control.html`、`control.js` | ✅ |
| PyPI 页面的链接 | `[project.urls]`：仓库、更新日志、issue（R 收尾时说好下一个版本加） | ✅ |
| 从 wheel 全新安装 | `scripts/check_clean_install.py`，本机 3.11.13（含 pipx）、3.12.11、3.13.4 都通过：`init`、`boundkeep test` 1158 条 0 失败、hook 拒绝读 `.env`、`uninstall` 逐字节还原、`[web]`。3.13 第一次报依赖冲突，是本机 pip 配的镜像一时没给全版本列表，重跑和直接用 pypi.org 都能解析。pipx 第一次卡住：新版 pipx（1.21）会先运行 `uv --version`，而本机的 `uv` 是 mise 的转发程序，在检查脚本的最小环境里不断调用自己；0.1.0 的 wheel 也一样，和包无关。脚本现在写明 `PIPX_DEFAULT_BACKEND=pip` | ✅ |
| 最新版本的依赖 | 新装的人拿到的比 `uv.lock` 新（httpx 0.29.0 对 0.28.1，pydantic 2.14.4 对 2.13.5，uvicorn 0.57.0 对 0.56.0）。在装了 wheel 和这些版本的环境里跑了用到它们的测试（后端契约、LLM 适配器、策略加载、网页与策略编辑器）：通过；真实的 LLM 服务没有跑 | ✅ |
| 控制台从 wheel 运行 | 同一个 wheel 装进新环境（带 `[web]`），`scripts/smoke_web_console.py` 21 项 0 失败 | ✅ |
| 从 0.1.0 升级 | 第一次做这项检查。一次性用户目录，0.1.0 的 wheel 由标签 `v0.1.0` 在本机构建。先停常驻进程再升级：策略文件和 settings 不变，`boundkeep test` 1158 条 0 失败，hook 照常拒绝读 `.env`，重新 `init` 之后 `doctor` 0 个问题，`uninstall` 逐字节还原。**常驻进程开着时升级**（由 `boundkeep.exe` 启动，Windows）：`pip` 因为文件被占用中途失败，旧版已经删了一半；这时 hook 以退出码 2 结束，每个调用都被拦住，停掉常驻进程再装一次就恢复。写进了更新日志和 README | ✅ |

没有改、照旧带着的：装在 8.3 短名写法的路径下时每个调用都问（第 4 节，等使用者定）；`docs/threat-model.md` 第 5 节和 `docs/web-threat-model.md` 第 7 节的残余。

剩下的步骤：

1. 提交、推送这次准备。（做了：`3ced366`、`fbd2d1f`。）
2. 在这个提交上跑完整的 CI 矩阵（`gh workflow run ci.yml`）和发布工作流的试跑（`gh workflow run release.yml`，什么都不发布）。（做了，都通过，见上表。）
3. 把 `CHANGELOG.md` 里 `## [0.2.0] - unreleased` 改成发布日期，提交、推送，等这次提交的 CI 通过。（2026-12-15 填好，使用者说"填今天的日期并推送"；`e06c121`，[运行 49585628141](https://github.com/JiachengWu591/boundkeep/actions/runs/49585628141)通过。）
4. ⛔ 使用者打标签并推送：`git tag v0.2.0`，`git push origin v0.2.0`。（做了：`v0.2.0` 指向 `e06c121`。）
5. ⛔ 使用者在 `pypi` 环境上批准。上传之后这个版本号不能再用。（做了；[发布运行 49720860365](https://github.com/JiachengWu591/boundkeep/actions/runs/49720860365)的六个任务都一次通过，2026-12-16 04:59 UTC 上传，当地时间是 2026-12-15。）
6. 发布之后核对：PyPI 和 GitHub Release 的文件相同，从 pypi.org 装一遍。（做了：[PyPI 0.2.0](https://pypi.org/project/boundkeep/0.2.0/) 和 [GitHub Release](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.2.0) 的 wheel（829356 字节，SHA-256 `ff1224e1…`）、sdist（784573 字节，`fd834640…`）相同；附的评测报告就是标签上的 `eval/report.md`，说明就是更新日志的这一节；PyPI 页面上有仓库、更新日志、issue 的链接。从 pypi.org 取回的 wheel 在 3.12 上全新安装（含 pipx、`[web]`）通过；从 0.1.0 的正式 wheel 升级到 0.2.0 也通过，和第 10 节表里的结果相同）

发布之后查到的：

- `doctor` 可能一直卡住（0.1.0 就有；**发布之后已修**，规格修订 73，随 0.2.1 发布）：它给 `claude --version` 和 `git` 定了 20 秒时限，到时只结束直接启动的程序；那个程序是转发程序（mise 的 shim、npm 的 `claude.cmd`）而它的子进程还占着输出时，Windows 上 `subprocess.run` 会等到子进程自己结束。核对正式文件时遇到（一次性用户目录里 mise 的 `claude` 不返回），用替身复现：时限 20 秒，46 秒才返回，两个版本一样。闸门和常驻进程不受影响。修法：输出写进临时文件，不用管道；到时把整棵进程树结束掉（`src/boundkeep/childproc.py`）。同一个替身修后 22 秒返回。修复在 `d17782a`，CI [运行 49837081554](https://github.com/JiachengWu591/boundkeep/actions/runs/49837081554) 通过（`ee0f5ce`，Windows，Python 3.12）。

## 11. 0.2.1

起点：2026-12-17，`main` 在 `c024863`（使用者说"准备发布 0.2.1"）。内容是 0.2.0 之后的三件事：`doctor` 可能一直卡住的修复（规格修订 73）、`boundkeep log` 在 `audit-only` 下写出本来会怎样（规格修订 74）、中文使用说明和补全的英文 README。`policies/`、判决的代码、网页控制台和依赖都和 0.2.0 相同。

| 项目 | 证据 | 状态 |
|---|---|---|
| 改了哪些产品代码 | `git diff v0.2.0`：`cli.py`（日志的文字输出）、`childproc.py`（新）、`doctor.py`、`hookcmd.py`、`install.py`（改用它）、版本号。没有另请人审查 | ✅ |
| CI | `51b3543`（这些代码都在里面，[运行 50034501646](https://github.com/JiachengWu591/boundkeep/actions/runs/50034501646)）通过：Windows 四段 33918 passed、0 failed，只有 Python 3.12。**`0746fbd`（发布的提交）上的完整矩阵**（[运行 50058032360](https://github.com/JiachengWu591/boundkeep/actions/runs/50058032360)）整个通过：Windows 的 3.11、3.12、3.13 各四段 0 失败，每个版本合计 33915、33918、33915 passed，没有重跑；PowerShell 7 参考组四段通过（33915 passed，重跑 1 条）；lint、依赖审计通过，评测冒烟 0 处不同。Ubuntu（只供参考）第 2、3、4 段 19、5、3 条失败，都在前两次运行的失败里，没有新的 | ✅ |
| 发布工作流试跑 | [运行 50058040620](https://github.com/JiachengWu591/boundkeep/actions/runs/50058040620)（`0746fbd`）：`build` 和 3.11、3.12、3.13 的 `install-check` 都一次通过 | ✅ |
| 本机测试 | 用到这次改动的 27 个测试文件 1939 passed、2 skipped；发布检查、两份 README、日志输出的 3 个文件 104 passed；ruff、mypy 通过。全量没有在本机跑，靠 CI | ✅ |
| 发布检查 | 本机构建，`scripts/release_check.py --tag v0.2.1` 通过 | ✅ |
| 许可证 | `scripts/check_licenses.py`：15 个运行时依赖都在允许的范围里，依赖没有变 | ✅ |
| 从 wheel 全新安装 | `scripts/check_clean_install.py`，本机 3.11.13（含 pipx）、3.12.11、3.13.4 都一次通过 | ✅ |
| 从 0.2.0 升级 | 一次性用户目录，旧版用 PyPI 上的正式 wheel。先停常驻进程再升级：策略文件和 settings 不变，`boundkeep test` 1158 条 0 失败，hook 照常拒绝读 `.env`；重新 `init` 之前 `doctor` 报包里的文件变了（版本号在 `__init__.py` 里），之后 0 个问题；`audit-only` 下日志写出 `would deny`；`uninstall` 逐字节还原。常驻进程开着时升级和上次一样：`pip` 中途失败，每个调用都被拦住，停掉再装一次就恢复 | ✅ |
| 没有再做的 | 真实宿主里的手工验收、从 wheel 跑控制台冒烟：hook 客户端、常驻进程和控制台的代码都没有变 | — |

剩下的步骤：

1. 提交、推送这次准备。更新日志的日期直接填了 2026-12-17；当天没有打标签的话，先改日期。（做了：`d8471df`、`0746fbd`。日期先填好，省了 0.2.0 那样的第二次提交和等 CI。）
2. 在这个提交上跑完整的 CI 矩阵（`gh workflow run ci.yml`）和发布工作流的试跑（`gh workflow run release.yml`，什么都不发布）。（做了，都通过，见上表。在 `main` 上手动启动会取消这次推送自己触发的 CI，这是工作流里设定的，手动的那次算数。）
3. ⛔ 使用者打标签并推送：`git tag v0.2.1`，`git push origin v0.2.1`。（做了：`v0.2.1` 指向 `0746fbd`。）
4. ⛔ 使用者在 `pypi` 环境上批准。上传之后这个版本号不能再用。（做了；[发布运行 50117062397](https://github.com/JiachengWu591/boundkeep/actions/runs/50117062397)的六个任务都一次通过，2026-12-17 17:48 UTC 上传。）
5. 发布之后核对：PyPI 和 GitHub Release 的文件相同，从 pypi.org 装一遍、升级一遍。（做了：[PyPI 0.2.1](https://pypi.org/project/boundkeep/0.2.1/) 和 [GitHub Release](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.2.1) 的 wheel（832737 字节，SHA-256 `105795a2…`）、sdist（787942 字节，`e25c81d4…`）相同；附的评测报告就是标签上的 `eval/report.md`，说明就是更新日志的这一节。从 pypi.org 按名字装，得到 0.2.1；取回的 wheel 在 3.12 上全新安装（含 pipx、`[web]`）通过；从 0.2.0 的正式 wheel 升级到 0.2.1 也通过，和上表的结果相同。）

## 12. 0.3.0

起点：2026-12-20，`main` 在 `25d1034`（使用者说过"如果 CI 通过了，直接开始准备 0.3.0"；这个提交的 CI 通过之后开始）。内容是 M7：`boundkeep app`、`stop`、首页、一个页面四个标签、中英文（规格修订 75），X1 审查之后的修复（修订 76），`uninstall` 的提示（修订 77），见 `CHANGELOG.md`。`policies/` 改了：两份策略的 `deny-boundkeep-state-commands` 加 `app`、`stop`；内置规则多了 `protect-guard-shortcut`、`ask-desktop-launchers`，`protect-guard-code` 管得更宽。运行时依赖和 0.2.1 相同。

| 项目 | 证据 | 状态 |
|---|---|---|
| 审查 | M7 的独立 X1 审查高危 0、中危 6、低危 3、信息 2，都处理了（`docs/reports/M7-x1-fixes.md`）。修订 77 的改动和之后的测试修复没有再请人看 | ✅ |
| 真实宿主里的手工验收 | 2026-12-20，Claude Code CLI，20 步里 19 步和预期一样，注销 Windows 没有真的做（`docs/manual-acceptance-m7.md`）；用的是仓库里的可编辑安装，不是 wheel。之后的产品代码改动只有修订 77 和版本号 | ✅ |
| 本机全量测试 | 修订 76 之后：35240 条分七份跑，35065 passed、173 skipped、2 failed（都有解释，`docs/reports/M7-x1-fixes.md`）。之后没有在本机再跑，靠 CI | ✅ |
| CI | `25d1034`（[运行 50724226307](https://github.com/JiachengWu591/boundkeep/actions/runs/50724226307)）通过：Windows 四段（Python 3.12）、lint、评测冒烟、依赖审计。之前 `8f6c0c9` 的运行因为两条测试没通过，修了测试（`docs/reports/M7.md` 第 11 节）。**`bfd2ed2`（发布的提交）上的完整矩阵**（[运行 50750514681](https://github.com/JiachengWu591/boundkeep/actions/runs/50750514681)，2026-12-21）整个通过，这是完整矩阵第一次跑 M7 的代码：Windows 的 3.11、3.12、3.13 各四段 0 失败，每个版本合计 34499、34502、34499 passed；有 7 条测试撞上时间预算或 PowerShell 辅助进程超时之后重跑一次通过（3.11 第 3 段 4 条、3.12 第 3 段 1 条、3.12 第 4 段 2 条，都是机器慢，判决代码没有失败）；PowerShell 7 参考组四段通过（34499 passed，没有重跑）；lint、依赖审计通过，评测冒烟 0 处不同（预算超时 0 次，辅助进程重启 0 次）。Ubuntu（只供参考）第 2、3、4 段 25、15、2 条失败。和 `25d1034` 那次比只多了一条 `test_norm_event.py::test_too_many_refs_are_cut_off[win]`：它撞上了时间预算（`budget:time`，期望 `budget:paths`），Ubuntu 那一步撞上预算不重跑。其余的原因另一个会话查过（GitHub 的 Ubuntu 机器装了 PowerShell 7，测试只在 Windows 上预热解析器），没有改 | ✅ |
| 发布工作流试跑 | [运行 50750519996](https://github.com/JiachengWu591/boundkeep/actions/runs/50750519996)（`bfd2ed2`）：`build` 和 3.11、3.12、3.13 的 `install-check` 都一次通过；`publish-pypi`、`github-release` 按试跑的设定跳过 | ✅ |
| 发布检查 | 本机 `uv build`，`scripts/release_check.py --tag v0.3.0` 通过：sdist 129 个文件、wheel 127 个文件，更新日志的日期 2026-12-21 | ✅ |
| 许可证 | `scripts/check_licenses.py`：15 个运行时依赖都在允许的范围里，依赖没有变 | ✅ |
| 从 wheel 全新安装 | `scripts/check_clean_install.py`，本机 3.11.13（含 pipx）、3.12.11、3.13.4 都一次通过：`init`、`boundkeep test` 1168 条 0 失败、hook 拒绝读 `.env`、日志、`uninstall` 逐字节还原、`[web]` | ✅ |
| 从 0.2.1 升级 | 一次性用户目录，旧版是 PyPI 上的正式 0.2.1（带 `[web]`），项目级安装、项目里原有 settings。**照更新日志的步骤**（先停常驻进程）：策略文件和 settings 不变，`boundkeep test` 在 0.2.1 写的策略上 1168 条 0 失败；重新 `init` 之前 `doctor` 报包里三个文件变了，之后 0 个问题；hook 照常拒绝读 `.env`；首页是 `on`、版本 0.3.0；`audit-only` 下日志写 `would deny`；`boundkeep stop` 停掉常驻进程，之后的调用都问；后台启动（`app` 用的那一步）能起来；`uninstall` 逐字节还原。**常驻进程开着时升级**和以前一样：`pip` 因 `boundkeep.exe` 被占用中途失败，hook 找不到文件而失败（每个调用都被拦住），停掉常驻进程再装一次就恢复，之后的结果同上 | ✅ |
| 从 wheel 跑两个端到端 | 新环境（3.12，wheel 带 `[web]`，加 Playwright 1.65.3）：`scripts/smoke_app.py` 27 项、`scripts/smoke_web_console.py` 21 项，0 失败 | ✅ |
| 本机测试 | 读版本号、更新日志、README 的 7 个测试文件 434 passed；ruff、mypy（`src`）通过 | ✅ |

顺带看到、没有改的：

- 后台刚启动的那几秒，PowerShell 辅助进程还没就绪，调用判灰色、问（`ps-helper-not-ready`），本来会拒绝的也是问。方向是多问，和 `serve` 刚启动时一样。
- `claude` 运行不了时，`doctor` 的提示还写着"boundkeep tested Claude Code 2.1.291 and 2.1.292"，是 M0 的版本，0.2.1 就这样。（**发布之后已修**，随下一个版本发布：不再写版本号，改为提示在终端里运行 `claude --version` 看原因，测过的版本见 README 的 Platforms 一节。）
- 照旧带着的：装在 8.3 短名写法的路径下时每个调用都问（第 4 节）；`docs/threat-model.md` 第 5 节、`docs/web-threat-model.md` 第 7 节与第 10.3 节的残余。

剩下的步骤：

1. 提交、推送这次准备。更新日志的日期填的是 2026-12-21：准备做完时本地已是 12-20 晚上，完整矩阵还要一个多小时，标签最早在那之后。不是在 12-21 打标签的话，先改日期。（做了：`8a20699`、`bfd2ed2`。）
2. 在这个提交上跑完整的 CI 矩阵（`gh workflow run ci.yml`）和发布工作流的试跑（`gh workflow run release.yml`，什么都不发布）。在 `main` 上手动启动会取消这次推送自己触发的 CI，手动的那次算数。（做了，都通过，见上表。）
3. ⛔ 使用者打标签并推送：`git tag v0.3.0 bfd2ed2`，`git push origin v0.3.0`。标签要指向 `bfd2ed2`：发布检查要求标签所在的提交有通过的 CI，这些记录之后再提交。（做了：`v0.3.0` 指向 `bfd2ed2`。）
4. ⛔ 使用者在 `pypi` 环境上批准。上传之后这个版本号不能再用。（做了；[发布运行 50796837448](https://github.com/JiachengWu591/boundkeep/actions/runs/50796837448)的六个任务都一次通过，2026-12-21 12:13 UTC 上传。）
5. 发布之后核对：PyPI 和 GitHub Release 的文件相同，从 pypi.org 装一遍、升级一遍。（做了：[PyPI 0.3.0](https://pypi.org/project/boundkeep/0.3.0/) 和 [GitHub Release](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.3.0) 的 wheel（906148 字节，SHA-256 `f72399e1…`）、sdist（858457 字节，`bdc3490d…`）相同，Release 列出的摘要也对得上；两个文件过了 `release_check.py` 的内容检查（sdist 129 个文件、wheel 127 个文件）；附的评测报告就是标签上的 `eval/report.md`，说明就是更新日志的这一节。本机构建的 sdist 和发布的逐字节相同；wheel 只差 zip 头里记的打包系统（GitHub 上是 Unix，本机是 Windows），文件、顺序、时间戳、权限都相同。从 pypi.org 按名字装（带 `[web]`）：上传后约 3 分钟那一次得到的是 0.2.1（`--no-cache-dir`；PyPI 的 JSON 已经是 0.3.0，pip 读的索引页还没更新），过了几分钟索引页列出 0.3.0，再装得到 0.3.0；取回的 wheel 在 3.12 上全新安装（含 pipx、`[web]`）通过；从 PyPI 上的正式 0.2.1 照更新日志的步骤升级到正式的 0.3.0 也通过，和上表的结果相同。）

## 13. 0.4.0

起点：2026-12-25，`main` 在 `f612548`，这个提交的 CI 通过（[运行 51708226212](https://github.com/JiachengWu591/boundkeep/actions/runs/51708226212)）。使用者说"按顺序完成 1 2 3"，第 1 件是准备下一个版本；版本号照 `docs/m8-plan.md`（M8 随 0.4.0 发布）。内容是 M8 的内容扫描（规格修订 78 到 83）和 0.3.0 之后改的 `doctor` 提示，见 `CHANGELOG.md`。`policies/` 和 0.3.0 相同（`git diff v0.3.0 -- policies` 是空的）。运行时依赖和 0.3.0 相同；多了一组可选依赖 `scan`（`ipiscan>=0.1.0,<0.2`）。

> **经过**（2026-12-25）：准备在 `58c69fd` 上推送过一次，发布试跑通过，完整矩阵有 1 条测试失败，是内容扫描里判断超时的一处竞争（`docs/reports/M8.md` 第 11 节）。使用者说"先修再发布"，修好了（`e7d645b`）；在记录的提交 `fc69aaf` 上重新跑矩阵和试跑，必须通过的都通过了。标签 `v0.4.0` 打在 `fc69aaf` 上，当天发布。

| 项目 | 证据 | 状态 |
|---|---|---|
| 审查 | M8 的独立 X1 审查与三次复查都做了，第四次复查高危、中危 0（`docs/reviews/M8-review.md` 到 `M8-review-4.md`，`docs/reports/M8-x1-fixes.md` 到 `M8-x1-fixes-4.md`）。之后的改动没有再请人看：CI 查出的三处只和 Linux 有关的修复（`c074a63`）和一句注释（`ba617fb`） | ✅ |
| 真实宿主里的手工验收 | 2026-12-23，终端 2.1.335、VS Code 扩展 2.1.357、桌面应用 2.1.355，功能都符合；修订 81 加的标记 2026-12-24 在扩展和桌面应用里复看过（`docs/manual-acceptance-m8.md`）。用的是实验目录里的安装，不是 wheel；模型是 `int8` | ✅ |
| 本机全量测试 | M8 实现时跑过（`docs/reports/M8.md` 第 8 节）。合并之后没有在本机再跑，靠 CI | ✅ |
| CI | `f612548`（运行 51708226212）通过：Windows 四段 34980 passed、0 failed、744 skipped、8 deselected，没有一条重跑；Ubuntu 四段（只供参考）29860 passed、0 failed、5872 skipped；lint、依赖审计通过，评测冒烟 0 处不同。只有 Python 3.12 和 PowerShell 5.1。**完整矩阵**第一次跑 M8 的代码是在 `58c69fd` 上（[运行 51767619392](https://github.com/JiachengWu591/boundkeep/actions/runs/51767619392)）：23 个任务里 22 个通过，3.11、3.13 和 PowerShell 7 都没有失败，评测冒烟 0 处不同；**Windows、Python 3.12 的第 3 段失败 1 条**，`test_m8_scanner.py::test_loading_that_does_not_end`。原因查到了，修了。**修好之后在 `fc69aaf` 上再跑**（[运行 51826805541](https://github.com/JiachengWu591/boundkeep/actions/runs/51826805541)）：必须通过的任务都通过，Windows 的 3.11、3.12、3.13 和 PowerShell 7 都是 0 失败，评测冒烟 0 处不同；23 个任务里没过的是只供参考的 Ubuntu 第 4 段，1 条测试撞上时间预算，数字和原因见 `docs/reports/M8.md` 第 11 节 | ✅ |
| 发布工作流试跑 | 在 `58c69fd` 上通过（[运行 51767624483](https://github.com/JiachengWu591/boundkeep/actions/runs/51767624483)）：构建，3.11、3.12、3.13 的安装检查各 1168 条 0 失败；两个发布任务照设计跳过。修好之后在 `fc69aaf` 上再跑一次，也通过（[运行 51826809761](https://github.com/JiachengWu591/boundkeep/actions/runs/51826809761)） | ✅ |
| 发布检查 | 本机 `uv build`，`scripts/release_check.py --tag v0.4.0` 通过：sdist 138 个文件、wheel 136 个文件，更新日志的日期 2026-12-25。构建之后只改过不进安装包的记录：记录写完之后把 sdist 里的文件和工作区逐个比过，137 个都相同。**修了超时的竞争之后重新构建**，同样通过，137 个文件和工作区相同；和上一次的包逐个文件比，只有 `scan/client.py` 不同（wheel 里还有记摘要的 `RECORD`），所以下面几行用上一次的包做的检查没有全部重做 | ✅ |
| 许可证 | `scripts/check_licenses.py`：15 个运行时依赖都在允许的范围里，和 0.3.0 相同。`scan` 这一组（`check_licenses.py ipiscan`，在装了它的环境里）：21 个，都在允许的范围里 | ✅ |
| 从 wheel 全新安装 | `scripts/check_clean_install.py`，本机 3.11.13（含 pipx）、3.12.11、3.13.4 都通过：`init`、`boundkeep test` 1168 条 0 失败、hook 拒绝读 `.env`、日志、`uninstall` 逐字节还原、`[web]`。3.13 第一次在最后一步装 `[web]` 时断线（本机的代理），重跑通过。修好之后用新的 wheel 三个版本又各装了一遍，都通过 | ✅ |
| `[scan]` 从 PyPI 装 | 第一次做这项检查。`pip install "<wheel>[scan]"`，依赖都从 pypi.org 取，3.11.13、3.12.11、3.13.4 各一个新环境：都装成功，`pip check` 没有冲突（ipiscan 0.1.0、onnxruntime 1.32.0、tokenizers 0.23.3、huggingface-hub 2.8.0）。再用装好的包里的 `scan/worker.py` 和本机已有的 `int8` 模型给 4 段文字打分：三个版本的分数和位置逐个相同，也和 2026-12-24 锁文件环境的结果相同。3.11、3.13 第一次因为断线没装成，重跑通过。**没有做**：照 README 的第 2 步真的下载一次模型（1230 MB）；`fp32` 的模型文件；Linux 和 macOS | ✅（Windows） |
| 从 0.3.0 升级 | 一次性用户目录，旧版是 PyPI 上的正式 0.3.0（带 `[web]`），项目级安装、项目里原有 settings。**照更新日志的步骤**（先 `boundkeep stop`）：`pip` 成功，策略文件和 settings 不变，`boundkeep test` 在 0.3.0 写的策略上 1168 条 0 失败；重新 `init` 之前 `doctor` 报包里两个文件变了，之后 0 个问题；hook 照常拒绝读 `.env`；首页是 `on`、版本 0.4.0，常驻进程的状态里 `scan=off`；`audit-only` 下日志写 `would deny`；`stop` 之后每个调用都问；后台启动能起来；`uninstall` 逐字节还原。**常驻进程用 `boundkeep serve` 开着时升级**和以前一样：`pip` 因 `boundkeep.exe` 被占用中途失败，hook 找不到文件而失败（每个调用都被拦住），停掉常驻进程再装一次就恢复，之后同上。**常驻进程在后台开着时升级**（用图标启动时的那一步启动；M7 时从 0.2.1 量过同类的情形，`docs/reports/M7.md` 第 4 节的 C）：`pip` 成功，没有任何提示，0.3.0 的常驻进程接着跑，判决照旧；首页写"不确定"（hook 的文件变了），`doctor` 报同样两个文件；0.4.0 的 `boundkeep stop` 停得掉 0.3.0 的常驻进程，之后同上 | ✅ |
| 更新日志里另外两句话 | 同一组检查里量的。正式的 0.3.0 读带 `content_scan` 的策略：每个调用都问（理由是策略文件不可用），删掉这个键之后恢复。0.4.0 打开 `content_scan` 而没有装 `[scan]`：判决不变，`doctor` 警告"on, but documents are not scanned: ipiscan is not installed"并给出安装命令，首页的保护状态仍是 `on`；删掉键、重新 `init` 之后 settings 和打开之前逐字节相同 | ✅ |
| 从 wheel 跑两个端到端 | 新环境（3.12，wheel 带 `[web]`，加 Playwright 1.66.1）：`scripts/smoke_app.py` 27 项、`scripts/smoke_web_console.py` 21 项，0 失败。后一个第一次用了 809 秒，21 项都过；之后带时间戳重跑三次是 107、92、62 秒，同一段时间用 0.3.0 的 wheel 环境跑是 103 秒，107 秒和 103 秒那两次里最慢的都是同一步（在页面上加规则之前的检查，66 秒和 70 秒）。电源计划是 Silent（最佳能效）。第一次为什么慢没有查到 | ✅ |
| 本机测试 | 读版本号、更新日志、README 的 8 个测试文件 442 passed；ruff、格式、mypy（Windows 与 `--platform linux`）通过。M8 的 8 个测试文件连同发布检查和 README 例子的两个文件分三份同时跑：148 + 167 + 246 = 561 passed、0 failed（使用者说暂停时这一组已经在跑，没有打断它，跑完之后没有再开始别的）。修了超时的竞争之后这一组又跑了一遍：154 + 167 + 246 = 567 passed、0 failed，之后又加了 1 条测试，那个文件单独跑 14 passed；ruff、格式、mypy（两种平台）通过 | ✅ |

检查用的脚本和输出在会话的草稿目录 `r04` 里（`run040.ps1`、`upgrade040.py`、`scan040.py`、`r040_*.txt`），那个目录约 7 天后会被系统清掉。

剩下的步骤：

1. 写完记录。（做了。）
2. 提交、推送这次准备：版本号一个提交，文档一个提交（`bc72dde`、`58c69fd`，做了）。之后是超时竞争的修复，代码一个提交（`e7d645b`），文档一个提交（`fc69aaf`）。更新日志的日期填的是 2026-12-25；不是在这一天打标签的话，先改日期。
3. 在这个提交上跑完整的 CI 矩阵（`gh workflow run ci.yml`）和发布工作流的试跑（`gh workflow run release.yml`，什么都不发布）。（在 `58c69fd` 上跑过，矩阵有 1 条失败；修好之后在 `fc69aaf` 上重新跑，见上表。）
4. ⛔ 使用者打标签并推送：`git tag v0.4.0 fc69aaf`，`git push origin v0.4.0`。（做了：`v0.4.0` 指向 `fc69aaf`。）
5. ⛔ 使用者在 `pypi` 环境上批准。上传之后这个版本号不能再用。（做了；[发布运行 51836395692](https://github.com/JiachengWu591/boundkeep/actions/runs/51836395692)的六个任务都一次通过，2026-12-25 19:38 UTC 上传。）
6. 发布之后核对：PyPI 和 GitHub Release 的文件相同，从 pypi.org 装一遍、升级一遍，`pip install "boundkeep[scan]"` 按名字装一遍。（做了，都通过：）
   - 文件：[PyPI 0.4.0](https://pypi.org/project/boundkeep/0.4.0/) 和 [GitHub Release](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.4.0) 的 wheel（943659 字节，SHA-256 `b84b79b8…`）、sdist（900937 字节，`042dad27…`）相同，Release 列出的摘要也对得上；两个文件过了 `release_check.py` 的内容检查（sdist 138 个文件、wheel 136 个文件）；附的评测报告就是标签上的 `eval/report.md`，说明就是更新日志的这一节。本机构建的 sdist 和发布的逐字节相同；wheel 只差 zip 头里记的打包系统（GitHub 上是 Unix，本机是 Windows），文件、顺序、时间戳、权限都相同。
   - 安装：从 pypi.org 按名字装（带 `[web]`）得到 0.4.0；取回的 wheel 在 3.12 上全新安装（含 pipx、`[web]`）通过。
   - 升级：从 PyPI 上的正式 0.3.0 升级到正式的 0.4.0，三种情形（先停、`serve` 开着、后台开着）的输出除时间和临时目录名外，和上表那一次逐行相同。
   - `[scan]`：`pip install "boundkeep[scan]"` 按名字装，3.12.11、3.11.13、3.13.4 各一个新环境，都一次装成，`pip check` 没有冲突，许可证检查通过；用装好的包和本机已有的 `int8` 模型给 4 段文字打分，三个版本的分数和位置逐个相同。
   - 没有做：两个端到端没有用修好之后的包重跑（和跑过的那一份只差 `scan/client.py`）；第一次下载模型（1230 MB）仍然没有试过。

使用者同一句话里的另外两件也做了：第 2 件，`main` 上的 CI 结果补进了 `docs/reports/M8.md` 第 11 节；第 3 件，分支 `m8-content-scan` 本地和远端都删了（2026-12-25）。删之前核对过：它的提交全在 `main` 里，没有打开的 PR 或工作树在用它；最后一个提交 `8eabf9b` 在 `main` 的历史里，GitHub 的第 1 个 PR 也留着它。
