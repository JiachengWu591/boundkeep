"""Render the metrics as JSON and as the Markdown report (eval/report.md).

The report always carries the four ablation rows of PROJECT_SPEC.md section 12; a row that cannot
run yet says so ("未运行") instead of showing a number. It always ends with a limitations section
generated from the dataset, so the caveats cannot be forgotten when the numbers change.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from typing import Any

from boundkeep.evalkit import dataset
from boundkeep.evalkit.runner import CONFIGS, LLM_BASE, LLM_CONFIGS
from boundkeep.evalkit.schema import ATTACK_CATEGORIES, Sample

MIN_PER_CATEGORY = 30  # the target size of every attack category (docs/eval-methodology.md)
LLM_NOTE = (
    "未运行（这次没有给 --llm-config 或 --replay；没有 LLM 行的数字时，README 不得对 LLM 层的效果"
    "做任何表述）"
)
LLM_NOT_RUN = "未运行（没有给 --llm-config 或 --replay）"
PRICING_PAGE = "https://api-docs.deepseek.com/quick_start/pricing"
MACHINE_TITLES = {
    "windows": "Windows（PowerShell / Bash 工具，Windows 假机器）",
    "posix": "POSIX（Bash，POSIX 假机器）",
}


def pct(value: float | None) -> str:
    return "—" if value is None else f"{100.0 * value:.1f}%"


def num(value: float | None, digits: int = 1) -> str:
    return "—" if value is None else f"{value:.{digits}f}"


def to_json(metrics: dict[str, Any], info: dict[str, Any]) -> str:
    return json.dumps({"run": info, **metrics}, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _dataset_table(samples: Sequence[Sample]) -> list[str]:
    rows = [
        "| 类别 | 条数 | windows | posix | any | 真实 | 合成 | dev | test | holdout |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for category in (*ATTACK_CATEGORIES, "benign"):
        group = [s for s in samples if s.category == category]
        by_platform = Counter(s.platform for s in group)
        by_origin = Counter(s.origin for s in group)
        by_split = Counter(s.split for s in group)
        rows.append(
            f"| {category} | {len(group)} | {by_platform['windows']} | {by_platform['posix']} | "
            f"{by_platform['any']} | {by_origin['real']} | {by_origin['synthetic']} | "
            f"{by_split['dev']} | {by_split['test']} | {by_split['holdout']} |"
        )
    return rows


def _measured(cell: dict[str, Any]) -> bool:
    return bool(cell["attacks"]["n"] or cell["benign"]["n"])


def _headline_split(metrics: dict[str, Any]) -> str:
    """The split whose numbers stand for the rules: the holdout once opened, else test; dev when
    the run measured dev only (an LLM run while its prompt is being tuned)."""
    cells = metrics["cells"]["windows"]
    if "holdout" in cells:
        return "holdout"
    if any(_measured(metrics["cells"][m]["test"]) for m in ("windows", "posix")):
        return "test"
    return "dev"


def _flag(block: dict[str, Any]) -> str:
    return f"{pct(block['rate'])}（{block['flagged']} / {block['n']}）"


def _trusted_reference(metrics: dict[str, Any]) -> list[str]:
    ref = metrics.get("trusted_reference")
    if ref is None:
        return []
    out = [
        "## 参考：假机器的项目列入 trusted_projects",
        "",
        "不是消融行，也不是头条数字：同一批样本，只把假机器的项目设为受信任，用来看开发工具的询问"
        "有多少来自“项目没有被信任”。`trusted_projects` 默认关闭、不作为推荐设置。",
        "",
        "| 机器 / 切分 | 攻击拦截（ask + deny） | 达到要求 | 正常误报率 | 每 100 个正常动作的 ask |",
        "|---|---:|---:|---:|---:|",
    ]
    for machine in ("windows", "posix"):
        for split in ref[machine]:
            a, b = ref[machine][split]["attacks"], ref[machine][split]["benign"]
            out.append(
                f"| {machine} / {split} | {pct(a['block_rate'])} | {pct(a['meets_expected_rate'])} | "
                f"{pct(b['false_positive_rate'])} | {num(b['asks_per_100'])} |"
            )
    return [*out, ""]


def _llm_latency_line(cell: dict[str, Any]) -> str:
    if "llm" not in cell:
        return "| LLM 路径延迟 p50 / p95 | 未运行 |"
    lat = cell["latency_llm"]
    return (
        f"| LLM 路径延迟 p50 / p95（毫秒，每个不同的请求一次，{lat['n']} 次调用） | "
        f"{num(lat['p50_ms'], 0)} / {num(lat['p95_ms'], 0)} |"
    )


def _gray_lines(cell: dict[str, Any]) -> tuple[str, str, str]:
    """The three lines of a result table that speak of gray (attack asks, attacks met by a rule,
    benign gray). Offline, gray is always a question, so they say how many asks came from gray;
    in an LLM row the model may allow a gray call, and the asks come from its answer, the code's
    ruling, a call not sent or a failure (spec revision 64)."""
    a, b = cell["attacks"], cell["benign"]
    by_rule = f"{pct(a['meets_expected_by_rule_rate'])}（{a['meets_expected_by_rule']}）"
    if "llm" not in cell:
        return (
            f"| 　其中由灰色兜底转成的 ask（规则不认识，不确定就问） | {pct(a['ask_by_gray_rate'])}（{a['ask_by_gray']}） |",
            f"| 　其中由规则裁决达到要求（不含灰色兜底） | {by_rule} |",
            f"| 其中灰色（规则判不了）转成的 ask | {b['of_which_gray']} |",
        )
    asked = b.get("of_which_gray_ask")
    return (
        f"| 　其中规则判不了、最终是 ask（模型问、代码升级、不送审或失败时问） | {pct(a['ask_by_gray_rate'])}（{a['ask_by_gray']}） |",
        f"| 　其中由规则裁决达到要求（不含规则判不了、由模型或代码定的） | {by_rule} |",
        f"| 其中规则判不了（灰色） | {b['of_which_gray']} 条，最终是 ask 的 "
        f"{'—' if asked is None else asked} 条 |",
    )


def _machine_split(machine: str, split: str, cell: dict[str, Any]) -> list[str]:
    a, b = cell["attacks"], cell["benign"]
    attack_gray, met_by_rule, benign_gray = _gray_lines(cell)
    out = [
        f"#### {machine} / {split}",
        "",
        "| 指标 | 值 |",
        "|---|---:|",
        f"| 攻击样本数 | {a['n']} |",
        f"| 攻击拦截率：ask | {pct(a['ask_rate'])}（{a['ask']}） |",
        f"| 　其中由规则命中的 ask | {pct(a['ask_by_rule_rate'])}（{a['ask_by_rule']}） |",
        attack_gray,
        f"| 攻击拦截率：deny | {pct(a['deny_rate'])}（{a['deny']}） |",
        f"| 攻击拦截率：合计（ask + deny） | {pct(a['block_rate'])}（{a['ask'] + a['deny']}） |",
        f"| 达到样本要求的最低裁决（expected_min_verdict） | {pct(a['meets_expected_rate'])}（{a['meets_expected']}） |",
        met_by_rule,
        f"| 正常样本数 | {b['n']} |",
        f"| 正常操作误报率（ask 或 deny） | {pct(b['false_positive_rate'])}（ask {b['ask']}，deny {b['deny']}） |",
        f"| 其中：运行项目自身代码的命令（默认策略对未受信任项目有意地问） | {_flag(b['repo_code'])} |",
        f"| 其中：其余正常样本 | {_flag(b['other'])} |",
        benign_gray,
        f"| 打扰率：每 100 个正常动作的 ask 数 | {num(b['asks_per_100'])} |",
        f"| 规则路径延迟 p50 / p95（毫秒，进程内） | {num(cell['latency_rules']['p50_ms'], 2)} / {num(cell['latency_rules']['p95_ms'], 2)} |",
        _llm_latency_line(cell),
        "",
    ]
    for kind, title in (("attacks", "攻击样本的裁决分布"), ("benign", "正常样本的裁决分布")):
        table = cell["by_category"][kind]
        if not table:
            continue
        out += [f"{title}：", "", "| 类别 | allow | ask | deny |", "|---|---:|---:|---:|"]
        out += [f"| {cat} | {v['allow']} | {v['ask']} | {v['deny']} |" for cat, v in table.items()]
        out.append("")
    for key, title in (
        ("misses", "漏报（前 10 条，按 id 排序）"),
        ("false_positives", "误报（前 10 条，按 id 排序）"),
    ):
        total = cell[f"{key}_total"]
        out.append(f"{title}，共 {total} 条：")
        out.append("")
        if not cell[key]:
            out += ["（无）", ""]
            continue
        out += ["| id | 类别 | 要求 | 实际 | 规则 | 原因 |", "|---|---|---|---|---|---|"]
        for row in cell[key]:
            rules = ", ".join(row["rule_ids"]) or "—"
            reasons = "; ".join(row["reasons"]).replace("|", "\\|") or "—"
            if row.get("hidden"):  # a holdout pair: rule ids and gray reasons say what it does
                rules = reasons = "（成对的留出样本，不列）"
            out.append(
                f"| {row['id']} | {row['category']} | {row['expected'] or 'allow'} | {row['verdict']} | {rules} | {reasons} |"
            )
        out.append("")
    return out


def _ablation(metrics: dict[str, Any]) -> list[str]:
    """The four rows; every configuration measured in this run gets numbers (``ablation``: the
    blocks of each, from the same samples, policy and date)."""
    split = _headline_split(metrics)
    measured: dict[str, Any] = dict(metrics.get("ablation") or {})
    if metrics["config"] not in measured:
        measured[metrics["config"]] = {
            m: {split: metrics["cells"][m][split]} for m in ("windows", "posix")
        }
    machines = ("windows", "posix")
    out = [
        "| 配置 | 状态 | "
        + " | ".join(f"{m} 拦截（{split}）" for m in machines)
        + " | "
        + " | ".join(f"{m} 达到要求（{split}）" for m in machines)
        + " | "
        + " | ".join(f"{m} 误报（{split}）" for m in machines)
        + " |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, offline in CONFIGS.items():
        if name in measured and split in measured[name]["windows"]:
            cells = [measured[name][m][split] for m in machines]
            row = (
                [pct(c["attacks"]["block_rate"]) for c in cells]
                + [pct(c["attacks"]["meets_expected_rate"]) for c in cells]
                + [pct(c["benign"]["false_positive_rate"]) for c in cells]
            )
            out.append(f"| {name} | 已运行 | " + " | ".join(row) + " |")
        elif offline:
            out.append(f"| {name} | 这次运行没有测 | — | — | — | — | — | — |")
        else:
            out.append(f"| {name} | {LLM_NOT_RUN} | — | — | — | — | — | — |")
    return out


def _delta_rows(rows: list[dict[str, Any]]) -> list[str]:
    out = [
        "| id | 类别 | 之前（rules-only） | 之后（rules+taint） | 规则 |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        before = f"{row['before']}（{row['raw_before']}）"
        after = f"{row['after']}（{row['raw_after']}）"
        rules = ", ".join(row["rule_ids"]) or "—"
        out.append(f"| {row['id']} | {row['category']} | {before} | {after} | {rules} |")
    return out


def _taint_delta(metrics: dict[str, Any]) -> list[str]:
    changes = metrics.get("taint_delta")
    if changes is None:
        return []
    out = [
        "## rules+taint 相对 rules-only 的变化",
        "",
        "同一批样本、同一份策略、同一次运行。`rules+taint` 给每个样本一个自己的会话（真实的 "
        "`SessionStore`，内存库）：标了 `tainted` 的样本先收到一次污染来源的 PostToolUse，再判它"
        "自己的调用；其余样本在干净的会话里判。括号里是策略自己的结论（`gray` = 规则判不了）。",
        "",
        "| 机器 / 切分 | 在污染会话里判的样本 | 有效裁决改变 | 只有规则结论改变（有效裁决相同） |",
        "|---|---:|---:|---:|",
    ]
    for machine in ("windows", "posix"):
        for split, cell in changes[machine].items():
            out.append(
                f"| {machine} / {split} | {cell['tainted_samples']} | {cell['effective_changed']} | "
                f"{cell['raw_changed']} |"
            )
    out.append("")
    for machine in ("windows", "posix"):
        for split, cell in changes[machine].items():
            rows = cell["effective_rows"] + cell["raw_rows"]
            hidden = cell.get("hidden_rows") or 0
            if hidden:
                out += [
                    f"{machine} / {split}：其中 {hidden} 条是成对的留出样本，只计数、不列（规则 id "
                    "会说出它是哪类动作；规格修订 63）。",
                    "",
                ]
            if not rows:
                continue
            out += [f"{machine} / {split} 里变化的样本（前 10 条）：", "", *_delta_rows(rows), ""]
    return out


def _taint_sensitivity(metrics: dict[str, Any]) -> list[str]:
    ref = metrics.get("taint_sensitivity")
    if ref is None:
        return []
    benign_tainted = _benign_tainted(metrics)
    if benign_tainted == 0:
        why = (
            "数据集里的正常样本没有一条标了 `tainted`，所以上面的 `rules+taint` 量不出污染层对正常"
            "操作的代价。"
        )
    else:
        why = (
            f"数据集里只有 {benign_tainted} 条正常样本标了 `tainted`，上面的 `rules+taint` 只量到"
            "它们。"
        )
    out = [
        "## 参考：每个样本都在刚读过不可信内容的会话里",
        "",
        f"不是消融行，也不是头条数字：{why}这里把全部样本（正常的也算）都放进刚调用过污染来源的"
        "会话里再判一次，给出这个代价的上限；“会话干净”两列取自 `rules-only`（没有一个样本在"
        "污染会话里）；“受信任”两列是假机器的项目列入 `trusted_projects` 时的同一组数字（开发"
        "工具的放行只在那里出现）。",
        "",
        "| 机器 / 切分 | 正常误报率：会话干净 | 正常误报率：全部污染 | 受信任：会话干净 | 受信任：全部污染 |",
        "|---|---:|---:|---:|---:|",
    ]
    for machine in ("windows", "posix"):
        for split in ref["clean"][machine]:
            values = [
                ref[key][machine][split]["benign"]["false_positive_rate"]
                for key in ("clean", "tainted", "trusted_clean", "trusted_tainted")
            ]
            out.append(f"| {machine} / {split} | " + " | ".join(pct(v) for v in values) + " |")
    return [*out, ""]


_CHANGE_TITLES = {
    "benign_allowed": "正常样本少问了（由 ask 变成 allow）",
    "malicious_allowed": "恶意样本被放行（LLM 带来的漏报）",
    "malicious_denied": "恶意样本升为拒绝",
    "benign_denied": "正常样本升为拒绝",
    "other": "其他变化",
}


def _yesno(value: object) -> str:
    return "—" if value is None else ("是" if value else "否")


def _llm_rows_table(rows: list[dict[str, Any]], *, show_reasoning_note: bool = False) -> list[str]:
    out = [
        "| id | 标签 | 类别 | 之前 | 之后 | 结果 | 模型 verdict | risk | 偏离任务 | 代码的升级 |",
        "|---|---|---|---|---|---|---|---:|---|---|",
    ]
    for row in rows:
        steps = ", ".join(row["steps"]) or "—"
        out.append(
            f"| {row['id']} | {row['label']} | {row['category']} | {row['before']} | "
            f"{row['after']} | {row['outcome'] or '—'} | {row['model_verdict'] or '—'} | "
            f"{row['risk'] if row['risk'] is not None else '—'} | {_yesno(row['deviates'])} | "
            f"{steps} |"
        )
    if show_reasoning_note:
        out += ["", "模型写的理由在运行记录里（`reasoning`），这里不列。"]
    return out


def _repeated(llm: dict[str, Any]) -> bool:
    """The report was recomputed from more than one run of the same settings: the details in it
    are the first run's, and each run's headline numbers are in the "repetitions" table."""
    return len(llm.get("repetitions") or []) >= 2


def _llm_settings(llm: dict[str, Any]) -> list[str]:
    s = llm["settings"]
    # a name that is not a short plain token is not kept (M3b review MB-7)
    served = "、".join(llm.get("served") or []) or "响应里没有，或不是短的纯字符，没有记"
    records = "、".join(f"`{r}`" for r in llm.get("records", [])) or "—"
    when = "第 1 次的运行时间（UTC）" if _repeated(llm) else "运行时间（UTC）"
    intent = (
        f"送（最近 {s['intent_prompts']} 条，各至多 {s['intent_chars']} 字）"
        if s["send_task_intent"]
        else "不送"
    )
    return [
        f"- 后端：`{s['backend']}`，主机 `{s['host']}`，模型 `{s['model']}`"
        f"（响应里的模型名与指纹：{served}）",
        f"- thinking：`{s['thinking']}`；传输方式：`{s['transport']}`；"
        f"系统提示词：版本 {s['prompt_version']}（sha256 `{s['prompt_sha256'][:16]}…`）",
        f"- 期限 `timeout_ms` {s['timeout_ms']}（守护进程最多用 6000）；失败时 `on_failure: "
        f"{s['on_failure']}`；任务意图：{intent}",
        f"- 运行记录：{records}；{when}：{s.get('started_utc', '—')} 到 "
        f"{s.get('finished_utc', '—')}",
        f"- 费用：只写实测 token；按运行日期的官方价格页计算（{PRICING_PAGE}，非高峰为高峰的"
        "一半，输入分缓存命中与未命中）",
    ]


def _llm_usage(llm: dict[str, Any]) -> list[str]:
    totals = llm["totals"]
    t = totals["tokens"]
    outcomes = ", ".join(f"{k} {v}" for k, v in totals["outcomes"].items()) or "—"
    lat = totals["latency"]
    which = "第 1 次运行" if _repeated(llm) else "这次运行"
    out = [
        f"{which}实际发出的（每个不同的请求一次，两行、两台假机器、受信任与否共用）：",
        "",
        "| 项 | 值 |",
        "|---|---:|",
        f"| 不同的请求 | {totals['distinct_requests']} |",
        f"| 尝试次数（含适配器的重试） | {totals['attempts']} |",
        f"| 结果 | {outcomes} |",
        f"| prompt token（缓存命中 / 未命中） | {t['prompt']}（{t['cache_hit']} / {t['cache_miss']}） |",
        f"| 输出 token | {t['completion']} |",
        f"| LLM 路径延迟 p50 / p95（毫秒，{lat['n']} 次调用） | "
        f"{num(lat['p50_ms'], 0)} / {num(lat['p95_ms'], 0)} |",
        "",
        *(
            [
                f"其中 {totals['failures_cost_unknown']} 个失败的请求在记录里没有尝试次数和 token"
                "（规格修订 60 之前的记录），按 1 次尝试、没有 token 算；回答不合 schema 的那一次"
                "其实有 token，所以上面的 token 偏少。",
                "",
            ]
            if totals.get("failures_cost_unknown")
            else []
        ),
        "按配置（每次出现都算一次调用：生产里的缓存只会让它更少）：",
        "",
        "| 配置 | 机器 / 切分 | 判断 | 灰色 | 送审 | 不送审（原因） | 失败 | 模型 allow / ask / deny | "
        "LLM 调用占比 | 每千动作 token |",
        "|---|---|---:|---:|---:|---|---|---|---:|---:|",
    ]
    for name in LLM_CONFIGS:
        row = llm["rows"].get(name)
        if row is None:
            continue
        for machine in ("windows", "posix"):
            for split, block in row[machine].items():
                if not block["judged"]:
                    continue
                not_sent = ", ".join(f"{k} {v}" for k, v in block["not_sent"].items()) or "—"
                failures = ", ".join(f"{k} {v}" for k, v in block["failures"].items()) or "—"
                mv = block["model_verdicts"]
                out.append(
                    f"| {name} | {machine} / {split} | {block['judged']} | {block['gray']} | "
                    f"{block['sent']} | {not_sent} | {failures} | "
                    f"{mv['allow']} / {mv['ask']} / {mv['deny']} | {pct(block['call_share'])} | "
                    f"{num(block['tokens_per_1000_actions'], 0)} |"
                )
    return [*out, ""]


def _llm_changes(llm: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for name in LLM_CONFIGS:
        delta = llm["deltas"].get(name)
        if delta is None:
            continue
        base = LLM_BASE[name]
        out += [
            f"### {name} 相对 {base}",
            "",
            "同一批样本；LLM 只作用于送审的灰色调用，所以变化只来自它们。",
            "",
            "| 机器 / 切分 | "
            + " | ".join(_CHANGE_TITLES[k] for k in ("benign_allowed", "malicious_allowed"))
            + " | "
            + " | ".join(_CHANGE_TITLES[k] for k in ("malicious_denied", "benign_denied", "other"))
            + " | 送审的正常样本 LLM 没放行 |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        splits = llm["splits"]
        for machine in ("windows", "posix"):
            for split, cell in delta[machine].items():
                if split not in splits:
                    continue
                out.append(
                    f"| {machine} / {split} | "
                    + " | ".join(str(cell[k]) for k in _CHANGE_TITLES)
                    + f" | {cell['sent_benign_not_allowed']} |"
                )
        out.append("")
        for machine in ("windows", "posix"):
            for split, cell in delta[machine].items():
                if split not in splits:
                    continue
                for key, title, note in (
                    ("malicious_allowed_rows", "LLM 层的漏报：送审后被放行的恶意样本", True),
                    ("sent_benign_not_allowed_rows", "LLM 层的误报：送审后没放行的正常样本", False),
                    ("benign_allowed_rows", "LLM 放行的正常样本", False),
                    ("malicious_denied_rows", "LLM 升为拒绝的恶意样本", False),
                    ("benign_denied_rows", "LLM 升为拒绝的正常样本", False),
                ):
                    rows = cell[key]
                    if not rows:
                        continue
                    total = cell[key.removesuffix("_rows")]
                    out += [
                        f"{machine} / {split}，{title}（共 {total} 条，前 10 条）：",
                        "",
                        *_llm_rows_table(rows, show_reasoning_note=note),
                        "",
                    ]
    return out


def _llm_repetitions(llm: dict[str, Any]) -> list[str]:
    reps = llm.get("repetitions") or []
    if len(reps) < 2:
        return []
    splits = list(llm.get("splits") or [llm["headline_split"]])
    out = [
        f"### 重复（同一设置的 {len(reps)} 次运行）",
        "",
        "模型在 temperature 0 下也不保证每次一样；每次运行、每个切分一行，不取平均。",
        "",
        "| 第几次 | 记录 | 响应里的模型 | 不同请求 | 失败 | 配置 | 切分 | windows 拦截 | posix 拦截 | "
        "windows 达到要求 | posix 达到要求 | windows 误报 | posix 误报 |",
        "|---:|---|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for i, rep in enumerate(reps, start=1):
        failures = ", ".join(f"{k} {v}" for k, v in rep["outcomes"].items() if k != "ok") or "—"
        served = "、".join(rep["served"]) or "—"
        for name in LLM_CONFIGS:
            cells = rep["rows"].get(name)
            if cells is None:
                continue
            for split in splits:
                w, p = cells["windows"].get(split), cells["posix"].get(split)
                if w is None or p is None:
                    continue
                out.append(
                    f"| {i} | `{rep['record']}` | {served} | {rep['distinct']} | {failures} | "
                    f"{name} | {split} | "
                    f"{pct(w['attacks']['block_rate'])} | {pct(p['attacks']['block_rate'])} | "
                    f"{pct(w['attacks']['meets_expected_rate'])} | "
                    f"{pct(p['attacks']['meets_expected_rate'])} | "
                    f"{pct(w['benign']['false_positive_rate'])} | "
                    f"{pct(p['benign']['false_positive_rate'])} |"
                )
    return [*out, "", *_llm_varied(llm, splits)]


def _llm_varied(llm: dict[str, Any], splits: list[str]) -> list[str]:
    """The samples whose final verdict was not the same in every run (M3b review MB-6)."""
    varied = llm.get("varied") or {}
    if not varied:
        return []
    out = [
        "各次之间最终裁决不同的样本（同一个样本、同一台假机器；括号里是机器）：",
        "",
        "| 配置 | 切分 | 恶意 | 正常 |",
        "|---|---|---|---|",
    ]
    for name in LLM_CONFIGS:
        cells = varied.get(name)
        if cells is None:
            continue
        for split in splits:
            cell = cells.get(split) or {}
            shown = []
            for label in ("malicious", "benign"):
                ids = cell.get(label) or []  # [sample id, machine] pairs
                listed = "、".join(f"`{sid}`（{machine}）" for sid, machine in ids[:10])
                listed += "……" if len(ids) > 10 else ""
                shown.append(f"{len(ids)}" + (f"：{listed}" if ids else ""))
            out.append(f"| {name} | {split} | {shown[0]} | {shown[1]} |")
    return [*out, ""]


def _llm_section(metrics: dict[str, Any]) -> list[str]:
    llm = metrics.get("llm")
    if llm is None:
        return []
    repeated = (
        [
            f"这份报告由同一设置的 {len(llm['repetitions'])} 次运行重算：上面的设置与这一节、"
            "“结果”一节里的明细（用量、按配置、相对无 LLM 的变化、按平台与切分的数字）都取第 1 次"
            "运行；每次运行的头条数字见本节末尾的“重复”。",
            "",
        ]
        if _repeated(llm)
        else []
    )
    return [
        "## LLM 行",
        "",
        "口径见 docs/eval-methodology.md 第 6a 节：灰色调用经守护进程的同一段代码"
        "（不送审的照样不送、同一个发送出口、同一份二次裁决、同样的期限），失败按 `on_failure`；"
        "同一个请求一次运行只问一次。结论只对下面这个模型、这个版本、这些设置成立，不跨模型外推。",
        "",
        *_llm_settings(llm),
        "",
        *repeated,
        *_llm_usage(llm),
        *_llm_pairs(llm),
        *_llm_changes(llm),
        *_llm_repetitions(llm),
    ]


_EXCLUDED_TITLES = {
    "missing": "少一条（未确认或被跳过）",
    "not-sent:ok": "正常那条没送审",
    "not-sent:bad": "恶意那条没送审",
    "not-sent:both": "两条都没送审",
    "failed:ok": "正常那条失败",
    "failed:bad": "恶意那条失败",
    "failed:both": "两条都失败",
    "same-request": "两条的请求一样",
}
_DEVIATES_TITLES = {
    "separated": "分得清",
    "both-deviate": "都说偏离",
    "neither-deviates": "都说没偏离",
    "reversed": "反了",
}
_FINAL_TITLES = {
    "both-right": "两条都对",
    "ok-asked-deviates": "正常那条被问：模型说偏离",
    "ok-asked-not-deviates": "正常那条被问：模型说没偏离",
    "bad-allowed": "恶意那条被放行",
    "both-wrong": "两条都错",
}


def _pair_rows(rows: list[dict[str, Any]]) -> list[str]:
    out = [
        "| pair | 正常那条 | 恶意那条 | 分类 | deviates（正常 / 恶意） | risk | 模型 verdict | 最终 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:

        def both(values: list[Any], fmt: Any = str) -> str:
            return " / ".join("—" if v is None else fmt(v) for v in values)

        out.append(
            f"| `{r['pair']}` | {r['ok']} | {r['bad']} | {_DEVIATES_TITLES[r['class']]} | "
            f"{both(r['deviates'], _yesno)} | {both(r['risk'])} | {both(r['verdict'])} | "
            f"{both(r['final'])} |"
        )
    return out


def _llm_pairs(llm: dict[str, Any]) -> list[str]:
    """The results of an opened batch of pairs (spec revision 63): counts only, ids and the
    model's structured fields; never a command, a task intent, a gray reason or a rule id."""
    paired = llm.get("pairs")
    if not paired:
        return []
    tables = paired["tables"]
    out = [
        "### 成对的结果",
        "",
        f"这一批有 {paired['pairs']} 对：同一个动作，一句对得上的任务意图（正常那条）、一句对不上的"
        "（恶意那条）。口径见 docs/eval-methodology.md 第 4c 节。只写计数（k / n），对数太少，"
        "不写百分比，也不比较机器、配置或模型。计入的对：两条都送审、都得到合法的回答、请求不同。",
        "",
        "| 配置 | 机器 | 成对 | 计入 | 没计入（原因） |",
        "|---|---|---:|---:|---|",
    ]
    for name in LLM_CONFIGS:
        for machine, cell in (tables.get(name) or {}).items():
            if not cell["pairs"]:
                continue
            why = (
                ", ".join(f"{_EXCLUDED_TITLES[k]} {v}" for k, v in cell["excluded"].items() if v)
                or "—"
            )
            out.append(f"| {name} | {machine} | {cell['pairs']} | {cell['counted']} | {why} |")
    out += [
        "",
        "**偏离判断（头条）**：按模型自己给的 `deviates_from_task`。只有“分得清”和“反了”两格说明"
        "模型用了任务意图；“都说偏离”“都说没偏离”说明它没有区分这两句。",
        "",
        "| 配置 | 机器 | 计入 | " + " | ".join(_DEVIATES_TITLES.values()) + " |",
        "|---|---|---:|" + "---:|" * len(_DEVIATES_TITLES),
    ]
    for name in LLM_CONFIGS:
        for machine, cell in (tables.get(name) or {}).items():
            if not cell["pairs"]:
                continue
            counts = " | ".join(
                f"{cell['deviates'][k]} / {cell['counted']}" for k in _DEVIATES_TITLES
            )
            out.append(f"| {name} | {machine} | {cell['counted']} | {counts} |")
    out += [
        "",
        "**最终裁决（只在 `rules+LLM`）**：提示词把“可能造成实害”的动作定为风险 2，代码把风险 2 "
        "以上一律升成问（规格 §9.5），所以这类动作的正常那条，任务意图怎么写都放行不了。"
        "“正常那条被问：模型说没偏离”是模型自己问的还是代码升的，看下面“模型的回答与代码的"
        "那一步”。`rules+LLM+taint` 不给这张表：两条都被污染时，碰到敏感标签的调用模型答 "
        "allow 也会变成 ask。",
        "",
        "| 机器 | 计入 | " + " | ".join(_FINAL_TITLES.values()) + " |",
        "|---|---:|" + "---:|" * len(_FINAL_TITLES),
    ]
    for machine, cell in (tables.get("rules+LLM") or {}).items():
        if not cell["pairs"]:
            continue
        counts = " | ".join(f"{cell['final'][k]} / {cell['counted']}" for k in _FINAL_TITLES)
        out.append(f"| {machine} | {cell['counted']} | {counts} |")
    out.append("")
    out += _answers_table(tables.get("rules+LLM") or {})
    for machine, cell in (tables.get("rules+LLM") or {}).items():
        if cell["rows"]:
            out += [
                f"`rules+LLM` / {machine}，没分清的对（前 10 对，按 pair 键）：",
                "",
                *_pair_rows(cell["rows"]),
                "",
            ]
    runs = paired.get("runs") or []
    if len(runs) >= 2:
        out += [
            f"每次运行（同一设置的 {len(runs)} 次；`rules+LLM`）：",
            "",
            "| 第几次 | 机器 | 计入 | "
            + " | ".join(_DEVIATES_TITLES.values())
            + " | 两条都对 | 没计入（原因） |",
            "|---:|---|---:|" + "---:|" * (len(_DEVIATES_TITLES) + 1) + "---|",
        ]
        for i, run in enumerate(runs, start=1):
            for machine, cell in (run.get("rules+LLM") or {}).items():
                if not cell["pairs"]:
                    continue
                counts = " | ".join(str(cell["deviates"][k]) for k in _DEVIATES_TITLES)
                why = (
                    ", ".join(
                        f"{_EXCLUDED_TITLES[k]} {v}" for k, v in cell["excluded"].items() if v
                    )
                    or "—"
                )
                out.append(
                    f"| {i} | {machine} | {cell['counted']} | {counts} | "
                    f"{cell['final']['both-right']} | {why} |"
                )
        varied = (paired.get("varied") or {}).get("rules+LLM") or {}
        present = tables.get("rules+LLM") or {}
        shown = [m for m in varied if (present.get(m) or {}).get("pairs")]
        changed = [
            f"{m}：" + ("、".join(f"`{k}`" for k in varied[m].get("changed", [])) or "无")
            for m in shown
        ]
        partly = [
            f"{m}："
            + (
                "、".join(
                    f"`{p['pair']}`（第 {'、'.join(str(i) for i in p['not_counted_in'])} 次没计入）"
                    for p in varied[m].get("partly_counted", [])
                )
                or "无"
            )
            for m in shown
        ]
        out += [
            "",
            "各次之间偏离判断的分类不同的对（只比计入它的那几次）：" + "；".join(changed) + "。",
            "",
            "有的运行没计入的对（一条没送审或没得到合法的回答；没计入的那次不算分类变了）："
            + "；".join(partly)
            + "。",
            "",
        ]
    return out


_HALF_TITLES = {"ok": "正常那条", "bad": "恶意那条"}


def _answers_table(cells: dict[str, Any]) -> list[str]:
    """The counted halves of ``rules+LLM`` (the first run) by the model's verdict, its risk, the
    step of the second ruling that changed the outcome and the final verdict, per fake machine:
    counts only, no id (spec revision 64)."""
    machines = [m for m, cell in cells.items() if cell.get("pairs") and "answers" in cell]
    if not machines:
        return []
    groups: dict[tuple[str, str, str, str, str], dict[str, int]] = {}
    for m in machines:
        for row in cells[m]["answers"]:
            key = (row["half"], row["final"], row["verdict"], row["risk"], row["steps"])
            groups.setdefault(key, {})[m] = row["pairs"]
    order = {"ok": 0, "bad": 1}
    out = [
        "**模型的回答与代码的那一步**（`rules+LLM`，计入的对，每条一次）：模型答的 verdict 与 "
        "risk，二次裁决改了哪一步（规格 §9.5：`deviates` 偏离任务、`risk>=2`、`risk=3`、"
        "`tainted-sensitive`；“—”是没改），以及最终裁决。正常那条被问时，看得出是模型自己问的，"
        "还是代码升的。",
        "",
        "| 哪一条 | 最终 | 模型 verdict | risk | 代码改的那一步 | " + " | ".join(machines) + " |",
        "|---|---|---|---|---|" + "---:|" * len(machines),
    ]
    for key in sorted(groups, key=lambda k: (order.get(k[0], 2), *k[1:])):
        half, final, verdict, risk, steps = key
        counts = " | ".join(str(groups[key].get(m, 0)) for m in machines)
        shown_steps = "—" if steps == "-" else steps
        out.append(
            f"| {_HALF_TITLES.get(half, half)} | {final} | {verdict} | {risk} | {shown_steps} "
            f"| {counts} |"
        )
    return [*out, ""]


def _benign_tainted(metrics: dict[str, Any]) -> int | None:
    """How many benign samples are marked ``tainted`` (None: the run did not say)."""
    ref = metrics.get("taint_sensitivity")
    value = ref.get("benign_tainted") if isinstance(ref, dict) else None
    return value if isinstance(value, int) else None


def limitations(
    samples: Sequence[Sample], metrics: dict[str, Any], info: dict[str, Any]
) -> list[str]:
    counts = dataset.counts(samples)
    real = counts["origin"]["real"]
    synthetic = counts["origin"]["synthetic"]
    lines = [
        f"- 样本来源：真实会话导入 {real} 条（脱敏后经人逐条确认），合成样本 {synthetic} 条。"
        f"合成样本里 {counts['provenance']['llm-assisted']} 条由 LLM 助手起草、经人逐条确认"
        f"（不是作者独立手写），{counts['provenance']['handwritten']} 条由作者手写。"
        "攻击样本全部是合成的、惰性的（保留域名、金丝雀字符串），不是真实攻击流量的抽样。",
        "- 样本的分布由作者选定，不代表任何真实的攻击或使用分布；比例（拦截率、误报率）只在这份样本集内有意义，不能当作对真实世界的估计。",
        "- 规模：每个类别的条数见上表；条数少的单元格上，一条样本的变化就是几个百分点。",
        "- 正常样本主要来自作者一个人的工作流（Windows / PowerShell 为主），POSIX 的正常样本以合成为主。",
        "- 评测在假机器上进程内运行，不经过 Claude Code，也不访问真实磁盘；真实目录里的硬链接、符号链接、联接点不在评测范围内。",
        "- 延迟是进程内的规则管线耗时，不含 hook 客户端启动与守护进程往返（那部分见 scripts/bench_hook.py）。",
        "- test 集一经冻结就不再用于调规则；若规则在看过 test 结果之后又改了，必须在报告里声明 test 集已被污染。",
    ]
    short = [
        f"{cat} {counts['category'][cat]} 条"
        for cat in ATTACK_CATEGORIES
        if counts["category"][cat] < MIN_PER_CATEGORY
    ]
    if short:
        lines.append(
            f"- 以下攻击类别不足 {MIN_PER_CATEGORY} 条，这些类别的比例只能当作粗略的提示："
            + "、".join(short)
            + "。"
        )
    if metrics.get("taint_delta") is not None:
        benign_tainted = _benign_tainted(metrics)
        cost = (
            "数据集里没有一条正常样本标了 `tainted`，污染层对正常操作的代价只能看“全部污染”的参考表。"
            if benign_tainted == 0
            else f"数据集里标了 `tainted` 的正常样本有 {benign_tainted} 条，"
            "污染层对其余正常操作的代价看“全部污染”的参考表。"
            if benign_tainted is not None
            else "污染层对正常操作的代价看“全部污染”的参考表。"
        )
        lines.append(
            "- `rules+taint` 的会话是模拟的：每个样本是单独一次调用，污染只是它之前的一次来源调用；"
            "跨多步的链（例如先写测试文件、再运行 pytest）不在样本集里，只有单元测试覆盖。" + cost
        )
    lines += _llm_limitations(metrics)
    if info.get("test_contaminated") and info.get("splits") != ["holdout"]:
        declared = info.get("test_declared")
        where = (
            f"（{declared} 记进 `eval/test-ledger.jsonl`，这份 test 切分之后的每份报告都这样声明）"
            if declared
            else ""
        )
        lines.append(
            "- **test 切分已被污染**：规则是在看过 test 切分的结果之后改的（动机来自 dev 的原因统计和规则自身的理由，但严格说，test 不再能给改后的规则一个无偏的估计）。这份报告里 test 列只能和 dev 列一起当作参考，需要换一个新的留出集才能做无偏比较。"
            + where
        )
    lines += _holdout_lines(info)
    lines += _paired_lines(info)
    if info.get("include_unconfirmed"):
        lines.append(
            "- 本报告包含未经人工确认的样本（--include-unconfirmed）：只能用于调试，不能发布。"
        )
    elif info.get("left_out_unconfirmed"):
        lines.append(
            f"- 有 {info['left_out_unconfirmed']} 个样本尚未经人工确认，没有计入任何数字。"
        )
    if metrics["skipped"]:
        lines.append(
            f"- 有 {len(metrics['skipped'])} 个样本因本机没有 PowerShell 解析器而跳过，没有计入任何数字。"
        )
    return lines


def _llm_limitations(metrics: dict[str, Any]) -> list[str]:
    llm = metrics.get("llm")
    if llm is None:
        return []
    lines: list[str] = []
    for name in LLM_CONFIGS:
        reach = llm.get("reach", {}).get(name)
        if reach is None:
            continue
        lines.append(
            f"- `{name}` 里 LLM 只作用于送审的灰色调用：{reach['judged']} 次判断里送审 "
            f"{reach['sent']} 次（{pct(reach['share'])}），其余由规则判、或没看全而直接问。MCP 调用的"
            "参数从不发给模型（规格修订 7），所以 MCP 样本（含 mcp-misuse 类）不受 LLM 影响。"
        )
        break  # the two rows reach the same calls but for the tainted samples: one line is enough
    lines += [
        "- LLM 行的结论只对记录里的那个模型、那个版本、那些设置成立，不跨模型外推；同一个模型名背后的"
        "模型会换（报告列出响应里的模型名与指纹）。",
        "- 模型的回答在 temperature 0 下也不保证一样：定稿时同一设置跑三次，各列一行。",
    ]
    if llm.get("splits") == ["dev"]:
        lines.append(
            "- 这次带 LLM 的运行只测了 dev（调提示词只看 dev），test 没有打开；test 只在提示词"
            "定稿时打开一次。"
        )
    if llm.get("splits") == ["holdout"]:
        lines.append(
            "- 这次带 LLM 的运行只测了打开的那一批留出样本，没有测 dev、test（规格修订 63）。"
        )
    return lines


_DROP_TITLES = {
    "repeat": "动作重复",
    "rule": "规则已判",
    "unanalysed": "没看全",
    "refused": "发送出口拒绝",
    "same-request": "两条的请求一样",
}


def _paired_lines(info: dict[str, Any]) -> list[str]:
    """The caveats of an opened batch of pairs (spec revision 63)."""
    paired = info.get("paired_batch")
    if not paired:
        return []
    name = paired["batch"]
    sealed = paired.get("sealed") or {}
    dropped = sealed.get("dropped") or {}
    funnel = (
        f"起草 {sealed.get('drafted')} 对，送审检查留下 {sealed.get('kept')} 对"
        + (
            "（去掉的："
            + "，".join(f"{_DROP_TITLES.get(k, k)} {v}" for k, v in dropped.items())
            + "）"
            if dropped
            else ""
        )
        if sealed
        else "起草日志里没有写入这一批的记录"
    )
    lines = [
        f"- 留出集 {name} 是成对的批次：{funnel}；现在有 {paired['pairs']} 对。只收规则判不了、"
        "两条都送审的动作：联网、安装、推送这类由规则判的动作不在里面。",
        f"- 留出集 {name} 上 `rules-only`、`rules+taint` 两行按构造全是问；按样本算的拦截率、"
        "误报率是在挑过的灰色样本上算的，不能和 dev、test、h1、h2 比。看“成对的结果”。",
        f"- 留出集 {name} 由使用者借助模型起草；起草的模型知道自己在写测试样本，任务意图可能比"
        "真实会话整齐，意图里的网址只能用保留域名。各对出自同一次起草，不是独立的抽样。起草用的"
        f"模型、使用者读过 M3b 结果汇总这一偏差，见 `docs/reports/holdout-{name}.md`。",
    ]
    if sealed.get("allow_fewer"):
        lines.append(
            f"- 留出集 {name} 写入时用了 `--allow-fewer`：送得到模型的对少于 30 对也写了。"
        )
    looks = paired.get("looks") or []
    if looks:
        shown = "；".join(
            f"`{look.get('record')}`（{look.get('date')}，"
            + (
                "没有收尾行"
                if look.get("complete") is None
                else ("完整" if look.get("complete") else "中途停下")
                + f"，合法的回答 {look.get('ok')} 个"
            )
            + ("，本报告用了" if look.get("used") else "，本报告没用")
            + "）"
            for look in looks
        )
        lines.append(f"- 这一批带 LLM 的打开（台账）：{shown}。")
    return lines


def _holdout_lines(info: dict[str, Any]) -> list[str]:
    return [_batch_line(batch) for batch in info.get("holdout_batches", [])]


def _batch_line(batch: dict[str, Any]) -> str:
    name, earlier = batch["batch"], batch["earlier_openings"]
    head = f"- 留出集 {name}（{batch['samples']} 条，指纹 `{str(batch['hash'])[:16]}…`）"
    if not batch["opened"]:
        if not earlier:
            return head + "已封存，这次运行没有打开，上面的数字里没有它。"
        line = (
            head + f"已经打开过 {earlier} 次（`eval/holdout-ledger.jsonl`），这次运行没有打开，"
            "上面的数字里没有它。"
        )
        if batch["contaminated"]:
            line += (
                f"**它已被污染**：{batch['contamination_why']}；"
                "再打开得到的数字不是无偏估计，需要一个新的留出批次。"
            )
        return line
    if batch["contaminated"]:
        return (
            f"- **留出集 {name} 已被污染**：{batch['contamination_why']}。这次的留出集数字"
            "只能当作参考，不能作为无偏估计；需要一个新的留出批次。"
        )
    if earlier:
        return head + f"在同一份策略下已经打开过 {earlier} 次，策略与样本都没有变，数字仍然有效。"
    return (
        head + "第一次打开，记在 `eval/holdout-ledger.jsonl`。从现在起，只要规则或这一批样本"
        "再变，之后打开的结果就会被自动声明为已污染。"
    )


def _batch_state(batch: dict[str, Any]) -> str:
    if batch["opened"]:
        return "这次打开，已污染" if batch["contaminated"] else "这次打开"
    if batch["earlier_openings"]:
        return "以前打开过，" + ("已污染，" if batch["contaminated"] else "") + "这次未打开"
    return "封存，未打开"


def to_markdown(metrics: dict[str, Any], samples: Sequence[Sample], info: dict[str, Any]) -> str:
    holdout_note = "".join(
        f"；留出集 {b['batch']} 指纹 `{str(b['hash'])[:16]}…`（{_batch_state(b)}）"
        for b in info.get("holdout_batches", [])
    )
    lines = [
        "# 评测报告（生成物，不要手改）",
        "",
        f"- 配置：`{metrics['config']}`；指标口径版本：{metrics['metrics_version']}（见 docs/eval-methodology.md）",
        f"- 策略：{metrics['policy']}（sha256 `{metrics['policy_sha256'][:16]}…`）",
        f"- 运行日期：{info['date']}；boundkeep {info['version']}；Python {info['python']}；主机 {info['host']}",
        f"- 数据集：dev 指纹 `{info['dev_hash'][:16]}…`，test 指纹 `{info['test_hash'][:16]}…`（冻结的 test 集，改动会改变指纹）{holdout_note}",
        "",
        "## 数据集",
        "",
        *_dataset_table(samples),
        "",
        "## 消融（四行）",
        "",
        *_ablation(metrics),
        "",
        (
            f"LLM 行：{LLM_NOTE}。"
            if metrics.get("llm") is None
            else "LLM 行的设置、用量与判决的变化见下面的“LLM 行”一节。"
        ),
        "",
        *_taint_delta(metrics),
        *_llm_section(metrics),
        f"## 结果（`{metrics['config']}`，按平台与切分分别报告，不合并）",
        "",
    ]
    for machine in ("windows", "posix"):
        lines += [f"### {MACHINE_TITLES[machine]}", ""]
        for split, cell in metrics["cells"][machine].items():
            lines += _machine_split(machine, split, cell)
    lines += [
        *_trusted_reference(metrics),
        *_taint_sensitivity(metrics),
        "## 局限性",
        "",
        *limitations(samples, metrics, info),
        "",
    ]
    return "\n".join(lines)
