# 发布准备（R）收尾记录

日期：2026-12-11。依据：`PROJECT_SPEC.md` §14 的 R 一行，`IMPLEMENTATION_PROMPTS.md` 的 R 一节，`docs/release-checklist.md`，`docs/reports/R-findings.md`，`docs/manual-acceptance-r.md`。

> 状态：使用者说"R 收尾"，之后说"提交并推送"。这份记录，以及清单、规格、`CLAUDE.md` 的改动，在 `124accb`，已推送；没有另打 `r-done`。

## 1. 结论

**R 的验收做到了，0.1.0 已于 2026-12-11 发布到 PyPI 和 GitHub Release。** 标签 `v0.1.0` 已经标出这次发布，没有另打 `r-done`。

| §14 的验收 | 证据 |
|---|---|
| README 的数字全部来自实测 | Results 一节的比率、样本数、送审比例、延迟，2026-12-11 逐项和 `eval/report.md` 对过，都一致（第 4 节） |
| CI 矩阵含 windows-latest：单元、一致性、夹具式 e2e | `.github/workflows/ci.yml`；发布的提交 `2f26b4e` 上的完整矩阵（[运行 48783822254](https://github.com/JiachengWu591/boundkeep/actions/runs/48783822254)）整个通过：Windows 的 3.11、3.12、3.13 各四段，0 次重跑 |
| 真实 Claude Code 的 e2e 手工执行 | `docs/manual-acceptance-r.md`：用 wheel 在 VS Code 扩展和 CLI 里各走一遍，判决都和预期一致，`uninstall` 之后 settings 逐字节相同 |
| 打包 | 发布工作流的 `build` 用 `scripts/release_check.py` 检查 sdist 和 wheel；PyPI 上的文件和 Release 附件逐字节相同（第 3 节） |
| 安全审查高危清零 | 21 条高危里 19 条修了，H-2、H-3 余下的部分有处理结论；中危都有结论（`docs/reports/R-findings.md`，`docs/threat-model.md` §5） |
| 从零环境可复现 | 发布工作流的 `install-check` 在三个 Python 版本上从 wheel 安装，走一遍 `init`、默认策略的测试、hook 拒绝读 `.env`、`uninstall`；发布之后又从 pypi.org 装了一次（第 3 节） |
| 仓库元数据与实际能力一致 | `pyproject.toml` 的 description、keywords、classifiers；GitHub 简介和 topics（清单第 6 节）。缺 `[project.urls]`，PyPI 页面上没有指向 GitHub 的链接（第 6 节） |
| 平台支持表只写有实测记录的平台 | README 的 Platforms 一节逐行对应 `docs/platforms.md`：只有 Windows 11 原生的 VS Code 扩展与交互式 CLI（PowerShell 工具） |

## 2. R 做了什么

| 日期 | 一步 | 记录 |
|---|---|---|
| 2026-12-08 | 开工：第一个版本定为 `0.1.0`，只读 Web 查看器随版本发布；汇总历次审查的高危、中危；规格修订 67（卸载按原样写回）、68（超过 32 KiB 的 shell 命令直接拒绝） | 清单开头、`R-findings.md` |
| 2026-12-08 到 12-09 | README 重排；新写 CHANGELOG、SECURITY、CONTRIBUTING、`docs/design-origin.md`、issue 与 PR 模板、`scripts/demo.py`；打包；许可证检查；从零安装的检查脚本 | 清单第 1 到 4 节 |
| 2026-12-09 | CI 的前三次运行：GitHub 的机器和开发机不一样（装了 PowerShell 7、PATH 上有 Git Bash、主目录更长、模块更新）；加了诊断探针 `--env-probe` | 清单第 4 节"CI"一行 |
| 2026-12-09 | 发布工作流和两次试跑：机器的 `TEMP` 是 8.3 短名的写法；3.12 上时过时不过 | 清单第 4 节"PyPI 可信发布"一行 |
| 2026-12-09 | 仓库设置：`pypi` 环境、私密漏洞报告、简介和 topics；使用者登录之后登记了 PyPI 的待定发布者 | 清单第 9 节 |
| 2026-12-09 到 12-10 | 完整矩阵的四次手动运行：查出 `.python-version` 让 3.11、3.13 的任务从没真跑过，3.11 的夹具用了 3.12 才有的接口；CI 里对辅助进程的计时拒绝重跑一次 | 清单第 4 节"Python 版本矩阵"一行 |
| 2026-12-10 | 用 wheel 在真实宿主里验收；规格修订 69（规则理由显示完整、`uninstall` 的提示照实说、README 写明项目级安装的范围） | `docs/manual-acceptance-r.md` |
| 2026-12-10 | CI 的重跑也覆盖 `budget:time` 和子进程里的 `boundkeep test` | `CLAUDE.md` 的 R 一条 |
| 2026-12-11 | CHANGELOG 填日期；打标签之前的完整矩阵查出 PowerShell 辅助进程空闲崩溃后可能不重启的竞争，修了（`bd6396b`），矩阵重跑通过 | 同上 |
| 2026-12-11 | 使用者打 `v0.1.0` 并推送、批准 `pypi` 环境；发布；README、清单、`CLAUDE.md` 记录（`44a4a4b`、`bba975a`） | 清单第 9 节第 7 项 |

## 3. 发布

- [发布运行 48814598267](https://github.com/JiachengWu591/boundkeep/actions/runs/48814598267)（标签 `v0.1.0`，轻量标签，指向 `2f26b4e`）：`build`、三个 `install-check`、`publish-pypi`（使用者批准 `pypi` 环境之后）、`github-release` 都通过。
- PyPI：[boundkeep 0.1.0](https://pypi.org/project/boundkeep/0.1.0/)，wheel 767120 字节（SHA-256 `bf2cef84…`），sdist 727941 字节（`6439121e…`），2026-12-11 15:42 UTC 上传。
- GitHub Release：[boundkeep 0.1.0](https://github.com/JiachengWu591/boundkeep/releases/tag/v0.1.0)，标为 Latest，说明取自 CHANGELOG 的这一节；附件里的 wheel、sdist 和 PyPI 上的哈希相同，评测报告就是标签上的 `eval/report.md`。
- 发布之后的检查：新的虚拟环境从 pypi.org 装 0.1.0，`--version` 显示 0.1.0；用一次性的用户目录跑 `boundkeep test`（默认策略），1158 条 0 失败。本机 pip 用的镜像那时还没同步到 0.1.0，所以加了 `--index-url https://pypi.org/simple`。

## 4. 收尾时核对的

- **README 的 Results 一节**：配置表四行的比率、test 切分的样本数（Windows 35 个攻击、71 个正常，POSIX 41、44）、送审比例（13.2%、16.5%）、LLM 的 p95（Windows 1.4 秒、POSIX 1.2 秒）、规则路径的 p50 / p95（4.9 / 11.0、3.0 / 5.2 毫秒），都和 `eval/report.md` 一致。
- **README 里讲相邻项目的两句**（清单第 1 节，原来是 ⚠️）：
  - cc-audit（ryo-ebata）的 GitHub 简介仍是给 Claude Code 的 skills、hooks、MCP 配置做"装前静态扫描"，和"check what you install"相符；
  - PyPI 上的 cc-audit 0.2.0（selimllc）仍是记录每个工具调用、拦截敏感文件的本地审计层，所以"other runtime hooks for Claude Code exist too"仍成立。
  - `docs/related-work.md` 的对照表是 2026-10-06 的调研，没有重做；README 写明了它按调研日期。
- **清单里的其余项**：
  - "PyPI 与 GitHub 上的名称可用性"已经不需要核对：0.1.0 已经以 `boundkeep` 这个名字发布，仓库是 `JiachengWu591/boundkeep`。
  - "GitHub Release 附评测报告"已完成。
  - Web 查看器的截图、演示的 GIF 是可选项，没有做。

## 5. 测试

- 发布的提交 `2f26b4e` 上跑过 CI 的完整矩阵（运行 48783822254）：Windows 3.11、3.12、3.13 各四段全部通过，每个版本约 3.3 万条，0 次重跑；PowerShell 7 参考组通过；Ubuntu 一组只供参考，第 2、3 段照旧失败。
- 本机最后一次全量是 2026-12-09（R 的改动，33497 passed、173 skipped、0 failed）；之后的修订 69、测试插件、辅助进程唤醒的修复只在 CI 里跑过全量。

## 6. 残余与计划

都不挡 R 的完成。

| 残余 | 说明 | 计划 |
|---|---|---|
| 装在 8.3 短名写法的路径下时每个调用都问 | boundkeep 给自己的包目录生成保护规则时，短名写法给不出 key，策略算不可用。方向是安全的，但提示里看不出该怎么办。一般的安装位置是长名 | 产品问题，要先改规格，等使用者定 |
| 缺 `[project.urls]` | PyPI 页面上没有指向 GitHub 的链接；已发布的版本改不了 | 下一个版本加 |
| PowerShell 辅助进程在慢机器上偶尔解析超时 | 多是 `using module`、`using assembly`；结果是灰色（问），方向安全；CI 里重跑一次 | 看 CI 汇总里的 `env-probe rerun:` |
| Ubuntu 上的测试失败 | 按 Windows 写的测试在 Linux 上没跳过；Linux 不在支持范围 | 声明支持 Linux 之前要处理 |
| 平台 | 只有 Windows 11 的两个宿主；Linux、macOS、WSL、Git Bash 作 shell 工具、Desktop 应用都不声明 | 路线图 |
| 已知残余（H-2、H-3 余下的部分、M-7、M-2 剩下的、收口时推迟的中危） | `docs/threat-model.md` §5 | 碰到再修 |
| `SECURITY.md` 的"7 天回复、30 天初步结论" | 是使用者的承诺；收尾时没有改 | 使用者要改随时改 |
| injection-blast-radius 的 README 顶部加一行（§15） | 另一个仓库 | 使用者定 |
| `docs/related-work.md` 的对照表 | 2026-10-06 的调研 | 下次大改 README 时重做 |
| 子代理输出里暴露过的 LLM 密钥（2026-12-03） | | 是否轮换由使用者定 |

## 7. 使用者的决定

- 2026-12-08：第一个版本 `0.1.0`；只读 Web 查看器随版本发布；漏洞报告走 GitHub 私密报告；卸载按原样写回（修订 67）；H-3 余下的部分、M-7、收口时推迟的中危列为已知残余；M-2 加大小上限（修订 68）。
- 2026-12-09：CI 以 Windows PowerShell 5.1 为主，PowerShell 7 另跑、只供参考；辅助进程的计时拒绝在 CI 里重跑一次。
- 2026-12-10：重跑也覆盖 `budget:time`；先修真实宿主验收查到的三处（修订 69）。
- 2026-12-11：先修辅助进程的竞争再跑矩阵；使用者打标签、推送、批准 `pypi` 环境。
- 2026-12-11：这份记录"提交并推送"（`124accb`），没有另打 `r-done`（`v0.1.0` 已经标出发布）。

## 8. 进入下一步的前置条件

- **M6**（Web 控制台：策略编辑器、待确认队列）：开工前读 `IMPLEMENTATION_PROMPTS.md` 的 M6 一节和规格 §11 的安全约束，先给计划。另有两件要使用者先定：
  - O-6 要不要在门里堵（先量代价）；
  - MW-5 留到改 `logstore` 时处理，M6 会碰到它。
- **0.1.1**（可选）：`[project.urls]`；短名路径的问题（如果使用者决定修）。发版仍是使用者的动作。
