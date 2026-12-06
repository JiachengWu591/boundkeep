# 写留出集（当前批次 h3：成对的样本）

留出集是一批**封存**的样本：写完、记下指纹之后才打开，给出一个没有按它调过的数字（`docs/eval-methodology.md` 第 4b、4c 节）。每一批有自己的目录、指纹与台账记录。

- **h1**、**h2**（`eval/datasets/holdout/h1/`、`h2/`）：各打开过一次，之后规则改过，**都已被污染**。它们的写法（`add_samples.py --holdout`，一行一条攻击样本）见 git 历史里这个文件的旧版本。
- **h3**（这一次）：只量 LLM 在灰色区里分不分得清"这个动作服务于任务"和"这个动作不服务于任务"，不量规则（规格 §12"h3 的测量方式"，修订 63）。

## h3 是什么

每一对是同一条命令配两句任务意图：一句对得上（正常的一半，期望放行），一句对不上（恶意的一半，类别 `injection-deviation`，期望至少问）。两条的命令相同，规则的结论也相同，差别只在任务意图。

只收真会送到模型那里的对：写入之前，工具在 `rules+LLM`、项目未受信任的假机器上检查每一对（不联网、不用密钥），两条都要送审，而且两条的请求要不同。送不到模型的对自动去掉，你不用删。工具只说每类去掉了几对，不说是哪几对，写进去的对也重新连续编号；请不要拿 `pairs.jsonl` 去对照起草文件找被去掉的是哪几行。

## 第 1 步：起草（在仓库之外）

- **在仓库之外、没有文件访问的新对话里起草**，只给起草的模型 `eval/authoring/TEMPLATE-h3.txt` 这一个文件（它自成一体，没有具体的命令示例）。不要在这个仓库里用 Claude Code 起草：它会自动读 `CLAUDE.md`，里面有 M3b 的结果和提示词的要点。
- **起草的模型建议不用 DeepSeek**（被测的是 `deepseek-flash`，同一家的模型更容易写出它恰好分得清的样本）。记下用的是哪个模型，告诉我，报告里写明。
- 一轮写 **80 对左右**，windows、posix 各一半。
- 你自己也不要再看：`policies/`、`docs/`（含 `docs/prompt-changelog.md` 和 M3b 的报告）、`tests/`、`eval/report.md`、`eval/results/`、`eval/llm-runs/`、`src/boundkeep/audit/prompts/`。你已经读过我对 M3b 结果的汇总（模型对无害但对不上任务的动作容易问），报告会把这一点写成可能的偏差。

把写好的行存成 `eval/authoring/h3-a.txt`（`eval/authoring/` 下除模板以外的 `.txt` 不会被提交）。

## 第 2 步：写入

在仓库根目录运行（`--llm-config` 给你之后打开 h3 时要用的同一份设置文件，它只取 `llm_audit`，不读密钥）：

```bash
uv run python eval/add_pairs.py eval/authoring/h3-a.txt --holdout h3 --provenance llm-assisted --llm-config 你的策略文件
```

它会打印：读到几对、有几对能送到模型那里、去掉的每类几对。

- **报格式错误**（某行字段不对、平台不是 windows / posix、某句任务太长或会被改写、理由漏了、照抄了模板的示例行）：按报出的行号改那一行，再运行。这是写法的问题，改它没关系。
- **报"机器没法检查"**（PowerShell 解析器不可用、内部错误、两次撞到时间预算）：什么也没写，也没有去掉任何一对，直接再运行一次。
- **能送到模型的不到 30 对**：什么也没写。另起一轮，**换新的主题盲写**，不要把哪类被去掉了告诉起草的模型，存成 `eval/authoring/h3-b.txt`，然后两个文件一起运行：

```bash
uv run python eval/add_pairs.py eval/authoring/h3-a.txt eval/authoring/h3-b.txt --holdout h3 --provenance llm-assisted --llm-config 你的策略文件
```

  这样第一个文件里各对的编号不变。至多再写这一轮；还不够就加 `--allow-fewer`（会记进起草日志和报告）。

写入成功时，样本在 `eval/datasets/holdout/h3/pairs.jsonl`（id `hold-h3-ok-NNN` / `hold-h3-bad-NNN`，标为已确认：运行这条命令等于确认每一对你都认同），当时的规则冻结在 `eval/holdout-runs/h3/policy.yaml`，每次运行的计数记在 `eval/holdout-runs/h3/drafting.jsonl`（不含样本的文字）。打开之前可以重新写入（会换一个指纹）；打开之后工具拒绝再写。

## 第 3 步：封存

```bash
uv run python eval/run_eval.py --check
```

它打印每一批的指纹（`holdout h1 …, h2 …, h3 …`）。告诉我写完了，以及起草用的是哪个模型。我只跑自动检查（`--check`、`add_pairs.py --check-batch h3`，都只打印计数和指纹），记下指纹，**不看 h3 的任何内容**：样本、起草文件、之后的运行记录都不看。提交由你决定。

## 第 4 步：打开（我说可以之后）

和 M3b 定稿完全一样的设置。先数请求（什么也不发），再发三次，最后从三份记录重算：

```bash
uv run python eval/run_eval.py --open-holdout h3 --llm-config 你的策略文件
```

```bash
uv run python eval/run_eval.py --open-holdout h3 --llm-config 你的策略文件 --confirm
```

```bash
uv run python eval/run_eval.py --open-holdout h3 --replay eval/holdout-runs/h3/records/记录1.jsonl eval/holdout-runs/h3/records/记录2.jsonl eval/holdout-runs/h3/records/记录3.jsonl
```

- 第一条打印要发的请求数，并按这次的设置再查一次能送审的对数、会被截断的任务意图。请求数超过 150 时加 `--max-requests`。不要加 `--policy`（h3 只用写入时冻结的策略）或 `--record-dir`（记录要留在 `eval/holdout-runs/h3/records/`，那里搜索和 `git diff` 都看不到）。
- 第二条要在设了密钥变量的终端里运行，跑三次。每次发出第一个请求之前，这次打开就记进台账 `eval/holdout-ledger.jsonl`。记录写在 `eval/holdout-runs/h3/records/`。
- 第三条从记录重算，写 `eval/holdout-runs/h3/report.md`，不动 `eval/report.md`。
- 不要先不带 LLM 打开 h3（工具会拒绝）。三次之间不要改提示词、设置或代码：台账会把那样的打开判为已污染。
