# 发布清单（步骤 R）

依据：`IMPLEMENTATION_PROMPTS.md` 的 R 一节、`PROJECT_SPEC.md` §14（R 一行）、§15、§17。这份清单在发布之前逐项勾选，每一项附证据（提交、报告、CI 运行的链接）。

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
| 安装与"不用 LLM"的快速开始；Claude Code 订阅与运行时 LLM 后端是两回事 | Install and quick start 一节 | ✅（发布前用 PyPI 上的包再走一遍） |
| 结果：数字都从 `eval/report.md` 摘取 | 2026-12-05 的数字，与 `eval/report.md` 一致 | ✅（发布前再核一次） |
| 平台支持表逐行对应 `docs/platforms.md` | Platforms 一节；`docs/platforms.md` 补了 M0 之后的实测记录 | ✅ |
| 路线图单独成节、标明"计划" | Roadmap 一节 | ✅ |
| 与相邻项目的关系：事实陈述、不贬低、不声称没有同类 | Related projects 一节；`docs/related-work.md` 是 2026-10-06 的调研 | ⚠️ 发布前按 PyPI 与 GitHub 的最新状态重新核对（要查外部网站） |
| Web 查看器的截图 | 去掉了 TODO，没有放截图 | ⚠️ 可选：用 `scripts/web_demo_log.py` 的演示日志截一张 |

## 2. 文档

| 文件 | 现状 | 状态 |
|---|---|---|
| `docs/threat-model.md` | 加了第 5 节：0.1.0 发布时已知的残余 | ✅ |
| `docs/design-origin.md` | 新写：思路的来源，没有复制代码 | ✅ |
| `docs/privacy.md` | 状态行改准；加了第 1c 节"怎样关掉 LLM 审计"；DeepSeek 的条款链接在第 1b 节 | ✅ |
| `docs/llm-backends.md`、`docs/eval-methodology.md`、`docs/hook-behavior.md` | 有 | ✅ |
| `docs/platforms.md` | 补了 M0 之后的实测记录 | ✅ |
| `CHANGELOG.md` | 新写，0.1.0 unreleased | ✅（发布时填日期） |
| `SECURITY.md` | 新写：私密报告、7 天回复、30 天初步结论、范围 | ⚠️ 使用者确认"7 天、30 天"的承诺，并在仓库设置里打开私密报告 |
| `CONTRIBUTING.md`、issue 与 PR 模板 | 新写（`.github/ISSUE_TEMPLATE/`、`pull_request_template.md`） | ✅ |

## 3. 演示

| 项目 | 现状 | 状态 |
|---|---|---|
| 脚本化的演示，"没装被劫持 vs 装了被拦下"，惰性载荷 | `scripts/demo.py`：临时目录里的家目录与项目、真实的守护进程与 hook；`--cast` 写 asciinema v2 录像 | ✅（GIF 要另装 `agg` 转换，没有做） |

## 4. 工程

| 项目 | 现状 | 状态 |
|---|---|---|
| CI：lint、类型检查、测试、离线评测冒烟 | `.github/workflows/ci.yml`：lint（ruff、mypy、分片检查）、windows-latest 四个分片（辅助进程用 Windows PowerShell 5.1：先把机器自带的 PowerShell 7 藏起来）、windows-latest 上 PowerShell 7 的四个分片（只在每周和手动运行，只供参考）、ubuntu-latest 四个分片（只供参考）、评测冒烟（`scripts/ci_eval_smoke.py`）、依赖审计。第一次运行（2026-12-09，`1641cef`，[运行 48310520889](https://github.com/JiachengWu591/boundkeep/actions/runs/48310520889)）：lint、评测冒烟、依赖审计通过；Windows 第 1、4 段通过，第 2 段 4 条、第 3 段 3 条失败，都出在 GitHub 机器和开发机的差别上（装了 PowerShell 7、PATH 上有 Git Bash、主目录更长、PowerShell 模块更新），判决没有错，测试和工作流已改（`1d082d3`，`CLAUDE.md` 的 R 一条）；Ubuntu 30 条失败，多是按 Windows 写的测试，没有处理。第二次运行（`fe0620a`，[运行 48321258673](https://github.com/JiachengWu591/boundkeep/actions/runs/48321258673)）：这 7 条都过了；新出两处时过时不过的失败（评测冒烟约 40 个 Windows 攻击样本、第 4 段一条测试由有结论变成灰色），推测是机器慢撞上了时间预算，没有证实；加了诊断（`ef82662`：测试的 `--env-probe`、冒烟列出因机器原因变灰的样本），等下一次运行 | ⚠️ 不稳定，原因在查 |
| 全量测试（本机） | 2026-12-09，R 的全部改动，分六段跑，不是一个进程：33497 passed、173 skipped、0 failed，合计与收集到的 33670 条相同，各段用时合计 1:43:59，开始和结束时代码的哈希相同。第一次全量有 33 条失败：规格修订 68 的上限先拒绝了旧测试里超过 32 KiB 的命令；另有 17 条因此空过（断言在一个动作都没有时也成立）。这些测试改为在抬高的上限下检查解析器和 PowerShell 辅助进程的内层预算，另加断言真实上限下直接拒绝、不送审。最后这次全量在每一段里记录上限在哪些测试里起作用：只有专门测它的 32 条（进程内记录；子进程里的测试没有超过 32 KiB 的命令） | ✅（Windows） |
| 分片 | `scripts/ci_shards.py` 按 `.github/test-durations.json`（本机实测的每个文件的用时）装箱：语料文件一片约 40 分钟，另三片各约 21 分钟 | ✅ |
| Python 版本矩阵 | push 与 PR 跑 3.12；每周和手动运行跑 3.11、3.12、3.13 | ✅（本机 3.11、3.12、3.13 从 wheel 安装都通过） |
| 依赖锁定 | `uv.lock`，CI 用 `UV_FROZEN` | ✅ |
| pip-audit、许可证检查 | CI 的 audit 作业；`scripts/check_licenses.py` 本机：15 个运行时依赖，全是宽松许可或 MPL-2.0 | ✅（pip-audit 没在本机跑） |
| 打包 | 版本只在 `src/boundkeep/__init__.py`（`tool.hatch.version`）；sdist 只带源码、两份策略、README、许可、CHANGELOG（725 KB，不带 `eval/`、测试与设计记录）；wheel 带默认策略、PowerShell 辅助进程、页面文件 | ✅ |
| pip 与 pipx 安装验证 | `scripts/check_clean_install.py`：3.11、3.12、3.13 各一个新环境，`init` → `boundkeep test` 1158/0 → hook 拒绝读 `.env` → 日志 → `uninstall` 后使用者的 settings 逐字节相同、`init` 新建的被删掉 → `[web]`；pipx 在 3.11 上 | ✅（Windows；Linux、macOS 没有） |
| 语义化版本与兼容的 Claude Code 版本范围 | 0.1.0；CHANGELOG 写了实测的 Claude Code 版本 | ✅ |
| PyPI 可信发布，提前注册包名 | 没有 | ⛔ |
| GitHub Release 附评测报告 | 没有 | ⛔（发布动作） |

## 5. 发布前自检（全新环境）

| 项目 | 现状 | 状态 |
|---|---|---|
| 从零安装，跑通 init → 拦一次 → 看日志 → uninstall 后 `settings.json` 与安装前逐字节相同 | `scripts/check_clean_install.py`（第 4 节）；逐字节相同靠规格修订 67 | ✅（用 hook 事件模拟 Claude Code，没有真实会话） |
| 没有任何 LLM 密钥的环境 | 检查脚本只给最小的环境，不带任何密钥 | ✅ |
| 每个声明支持的平台与宿主各跑一遍（含 Windows 只有 PowerShell 的会话） | Windows 11 的 VS Code 扩展与交互式 CLI | ⛔ 用发布的 wheel 在真实 Claude Code 里走一遍：使用者做 |

## 6. 仓库元数据（§17）

| 项目 | 现状 | 状态 |
|---|---|---|
| `pyproject.toml` 的 description、keywords | 已按 §17 | ✅ |
| classifiers | `3 - Alpha`、Python 3.11 到 3.13、Windows | ✅ |
| GitHub About 简介、topics | §17 的阶段二简介与 topics（含 `windows`、`powershell`、`mcp`、`openai-compatible`、`deepseek`）的条件都已满足 | ⛔ |
| PyPI 与 GitHub 上的名称可用性 | 没有核对 | ⛔（核对会把项目名发到外部服务，由使用者做或明确让我做） |
| injection-blast-radius 的 README 顶部加一行"已落地于 boundkeep"（§15） | 发布之后 | ⛔ |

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
