# 设计渊源

boundkeep 的思路来自作者的另一个项目 [injection-blast-radius](https://github.com/JiachengWu591/injection-blast-radius)：一个针对提示注入的防御参考设计。boundkeep 把它落到一个具体的地方：Claude Code 的工具调用 hook。两个是独立的仓库，boundkeep 不依赖它的代码（`PROJECT_SPEC.md` §15）。

## 1. 从它来的

- **分层**：先用确定性的规则判断清楚的情形，判断不了的才交给更贵、更不确定的一层。boundkeep 是三层：规则、会话状态（任务意图与污染标记）、可选的 LLM 意图审计（`PROJECT_SPEC.md` §7）。
- **失败即关闭**：任何一层出错、超时、看不懂，结果都偏向更严，不会因为出错而放行（§10）。
- **目标是提高攻击的成本**，不是让攻击不可能：被注入的 agent 要绕过闸门，得付出更多、留下记录，而不是什么都不做就能得手。所以文档里不说"能防住"，只说拦下了什么、在什么数据上量过（`docs/threat-model.md`、`eval/report.md`）。

## 2. 没有从它来的

- **没有复制代码**。规格允许把审计提示词、schema、攻击场景从原项目拷过来并在这里记来源 commit（§15）；实际上 M3a 的审计提示词与 schema 是照 boundkeep 的规格从头写的（`docs/reports/M3a.md`），所以这里没有要记的来源 commit。以后真的复制了，在下面记下文件、来源 commit 与日期。
- 规则层、命令解析（Bash、PowerShell）、路径规范化、会话库、评测框架、Web 查看器都是这个项目自己的。

## 3. 两边的关系

- 原项目讲的是一般的防御结构；boundkeep 是一个能装、能量的具体实现，只管 Claude Code 的工具调用（`README.md` 的 What it is not）。
- boundkeep 发布第一个版本之后，原项目的 README 顶部加一行"已落地于 boundkeep"（§15；那个仓库由作者自己改）。

## 复制记录

（暂无。）
