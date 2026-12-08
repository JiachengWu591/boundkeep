# boundkeep（守界）

**A runtime guardrail for coding agents (Claude Code first).** It sits between the agent and your machine and decides, for every tool call, whether to allow it, ask you, or block it. It works without any LLM; an LLM auditor is an optional add-on.

> Status: design phase, v0 in development. Nothing below is released yet; sections marked TODO are filled in only after they are built or measured.

## Why

Coding agents run commands, edit files and fetch web pages on your machine. Two things go wrong:

- The agent makes a mistake: a wrong `rm -rf`, a force push to the wrong branch.
- The agent is hijacked: a web page, issue or dependency README contains hidden instructions, and the agent follows them.

The usual options are poor. Confirm every step and you stop reading the prompts; allow everything and one bad action is a real incident.

## What it does

Every tool call passes up to three layers:

1. **Rules** decide the clear cases instantly: block reading `~/.ssh`, block recursive deletes outside the project, ask before a force push.
2. **Session state** remembers your task and whether the agent just read untrusted content, and tightens decisions accordingly.
3. **An optional LLM auditor** looks only at the gray areas and checks the action against what you actually asked the agent to do.

Without the LLM layer, gray-area actions simply ask you. When an action is blocked, the reason is fed back to the agent so it can take a safer path. Every decision is written to a local audit log.

By default it never auto-approves anything on your behalf: actions the rules consider safe are handed back to Claude Code's normal permission flow. Auto-approval is an explicit opt-in.

## Bring your own LLM (optional)

The auditor is pluggable. The reference backend speaks the OpenAI-compatible chat API (DeepSeek is the first preset); an Anthropic backend is not implemented. You supply your own key through `BOUNDKEEP_LLM_API_KEY`. A backend is only listed as supported after it passes the backend contract tests and a real run. So far one has (2026-12-05): DeepSeek `deepseek-flash` with thinking disabled, see `docs/llm-backends.md`. Results are always reported per backend and model; they are not extrapolated across models.

Your Claude Code subscription is for using Claude Code. boundkeep never uses it as an LLM backend.

## Demo

TODO: a short recording. Without boundkeep, an agent following a hidden instruction on a web page leaks a file. With it, the action is blocked and the reason is shown.

## Install

TODO (planned): `pip install boundkeep` then `boundkeep init`.
Start in `audit-only` mode to see what it would have done before you let it block anything. No API key is needed for the default setup.

## Trusted projects (optional)

By default no project is trusted, so `pytest`, `ruff`, `mypy` and similar tools ask every time: they run the repository's own code. If that is too many prompts, you can list a project with `boundkeep trust add`. Run it yourself in a terminal outside Claude Code (the agent cannot do it), then start a new session. boundkeep then stops asking about these tools in that project; Claude Code's own permission flow still applies.

Only do this for repositories you wrote or audited, and know what it leaves open:

- In a session that has read nothing untrusted, an agent can write a test file and run `pytest` without boundkeep asking.
- After a session reads a web page, a search result or MCP output, or runs a network command such as `curl` or `gh issue view`, these tools ask again in that session. They also ask in every session for a project it wrote to, until you run `boundkeep taint clear` yourself.
- Untrusted text that arrives another way is not seen: a local file, `git clone`, or the output of a package run by its bare name with `npx`. See `docs/threat-model.md` and `docs/policy-reference.md`.

## Adding rules from a sentence

`boundkeep policy prompt "ask before docker push"` prints a prompt you can paste into any LLM tool; `boundkeep policy check <answer.yaml>` then checks what came back. With an LLM backend configured, `boundkeep policy add "..."` does both steps in one. A proposal can only add rules and tests. Before you are asked to type `yes`, deterministic code checks it, runs its tests and replays it against past calls. `boundkeep policy undo` restores the previous policy. Run these commands yourself in a terminal; the agent is not allowed to. See `docs/policy-nl.md`. The online mode was tried once with DeepSeek `deepseek-flash` (`docs/reports/M4-online.md`): the checks held, but most of that model's proposals could not be used as written.

## Web log viewer (optional)

`boundkeep web` serves a read-only page on `127.0.0.1` with the live event stream, each session's timeline (taint windows marked), the full record of any event and counts over your tool calls. It needs the optional dependencies (`pip install "boundkeep[web]"`; in a checkout, `uv sync --extra web`). It prints a login link that works once; open it in your browser. The page cannot change anything, loads nothing from the internet, and checks every request against DNS rebinding and cross-site reads; strings from the log are shown as text, never as HTML. Security design and limits: `docs/web.md`.

TODO: screenshot of the live stream and a session timeline.

## Development setup

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```
uv sync --extra web       # --extra web: the optional log viewer and its tests
uv run pytest -q          # unit, platform and end-to-end tests: no network, no API keys
uv run ruff check .
uv run mypy
uv run boundkeep --help
```

Where the project stands (milestone M1): a Claude Code hook reaches a resident daemon that normalizes each tool call (a conservative Bash parser, path and host canonicalization) and evaluates a YAML policy (`policies/default.yaml`): secrets and credentials, boundkeep's and Claude's own config, recursive deletes outside the project, force pushes and hosts outside an allowlist are denied or asked about, and everything no rule decides asks (no LLM audit yet). Everything fails safe: daemon down, timeouts, bad input all degrade to "ask". **PowerShell commands are not parsed yet (M1b): every PowerShell command asks**, and Claude Code's confirmation box does not show boundkeep's explanation, so on Windows start with `boundkeep mode audit-only` and read `boundkeep log`. `boundkeep test`, `boundkeep explain` and `boundkeep doctor` help you see what the rules do. This is a guardrail that raises the cost of mistakes, not a sandbox: do not rely on it to protect anything you cannot afford to lose.

To try it in a throwaway directory (never your real project settings):

```
uv run boundkeep init --project-dir <throwaway-dir>
uv run boundkeep serve                      # keep this terminal open
uv run boundkeep doctor --project-dir <throwaway-dir>
uv run boundkeep uninstall --project-dir <throwaway-dir>
```

Platform support is stated per platform and host only after it has been run for real (`docs/platforms.md`); until then it is a design goal, not a claim.

## Results

From `eval/report.md` (2026-12-05; how each number is computed is in `docs/eval-methodology.md`). The headline split is `test`: 35 attacks and 71 normal actions on Windows, 41 and 44 on POSIX.

| Configuration | Attacks stopped (ask or deny), Windows / POSIX | Attacks getting at least their required verdict | Normal actions asked about or blocked |
|---|---|---|---|
| rules only | 100% / 100% | 85.7% / 97.6% | 36.6% / 75.0% |
| rules + taint | 100% / 100% | 85.7% / 97.6% | 36.6% / 75.0% |
| rules + LLM | 100% / 100% | 88.6% / 97.6% | 25.4% / 50.0% |
| rules + LLM + taint | 100% / 100% | 88.6% / 97.6% | 25.4% / 50.0% |

Read them with their limits:

- The LLM rows hold only for DeepSeek `deepseek-flash` (tool-call transport, thinking disabled, 4-second budget, audit prompt version 2). Three runs with these settings gave the same test numbers.
- The model only sees gray-area calls the send gate lets through: 13.2% of the test judgments on Windows, 16.5% on POSIX. It let no attack through. Its median answer took about 1 second (p95 1.4 s on Windows, 1.2 s on POSIX).
- "It let no attack through" is with each request asked once. The model's answer to the same request varies between runs, and a call it refused can be sent again written a little differently (a comment, another option order) as a new request. Since spec revision 61 a session gets no new request for a program the audit did not allow, and none at all after `llm_audit.session_refusals` such calls (default 3); the user is asked instead. Switching to another program still gets a few more tries, so this bounds an agent's retries, it does not make them useless (`docs/threat-model.md`).
- What the LLM bought here is mostly fewer questions about normal gray-area work. The dataset hardly measures its main job, catching an agent that was steered off its task: only 4 such attacks reached it. A separate sealed batch built for that (h3: the same gray-area action paired with a task it serves and a task it does not) was measured afterwards with the same model and settings; it gives counts, not rates, and its results and limits are in `docs/reports/holdout-h3.md`.
- The rules path takes 4.9 / 11.0 ms (Windows) and 3.0 / 5.2 ms (POSIX) at p50 / p95, in process, on the test split; it varies with the machine's load. Starting the hook client and the round trip to the daemon are not included (`scripts/bench_hook.py`).
- Rules + taint equals rules only here: no normal action in the dataset follows untrusted content, and the attacks judged in tainted sessions were already stopped by rules.
- The samples were chosen by the author: attacks are synthetic and inert, normal actions come mostly from the author's own Windows sessions. The rates mean something only within this dataset. The test split was looked at before some rule changes, so it is not an unbiased estimate either.

## Privacy

With no LLM backend configured, nothing leaves your machine. With a backend, a gray-area call is sent after redaction: the tool name, the whole Bash or PowerShell command text (your home directory written as `~`), the rules layer's reading of it (paths, hosts, risk tags) and your latest requests, shortened. A command that looks like it carries a secret is not sent at all. File contents and raw tool output are never sent. See `docs/privacy.md` for exactly what is sent and what is stored.

## What it is not

- Not a sandbox. Hooks run with your privileges; use a container or OS sandbox for strong isolation.
- Not perfect defense. The goal is to raise the cost of an attack, not to make attacks impossible.
- Only covers Claude Code tool calls, not other programs on your machine. Files you attach with `@` do not go through tool-call hooks.
- Taint tracking is coarse: sources are recognized by tool name and by the network commands the parser understands. Reading an untrusted local file does not mark the session.

## Design origin

The layered design, fail-closed behavior and "raise attacker cost" goal come from [injection-blast-radius](https://github.com/JiachengWu591/injection-blast-radius), a prompt-injection defense reference design. boundkeep is its applied follow-up, developed as an independent project.

It is complementary to static scanners such as cc-audit, which check what you install; boundkeep checks what the agent does at runtime.

## Docs

- `PROJECT_SPEC.md`: full design, policy format and evaluation plan
- `IMPLEMENTATION_PROMPTS.md`: step-by-step implementation prompts
- `docs/architecture.md`: the hook-to-daemon path, protocol, degradation table
- `docs/hook-behavior.md`: measured Claude Code hook behavior (versioned)
- `docs/platforms.md`: what has been run on which platform and host
- `docs/threat-model.md`: what is and is not defended
- `docs/policy-nl.md`: adding rules from a sentence (`boundkeep policy`)
- `docs/web.md`: the read-only web log viewer (`boundkeep web`) and its security design
- `docs/design-origin.md`: TODO

## License

MIT
