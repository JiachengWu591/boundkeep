# Changelog

All notable changes to boundkeep are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the policy format or the defaults; the entry says so when it does.

## [0.4.0] - 2026-12-25

An optional content scan: a hint when a documentation file the agent has read may hold instructions aimed at an AI. It is off unless you turn it on, and its result changes no decision. The shipped policies and every decision are those of 0.3.0; the policy format gains one optional key.

### Upgrading from 0.3.0

1. Close your Claude Code sessions and the page's window, and run `boundkeep stop` **first** (Ctrl+C for a `boundkeep serve` or `boundkeep web` in a terminal). A daemon that the icon started keeps running through an upgrade and goes on with the old code, without a word from `pip`; one started as `boundkeep serve` makes the upgrade stop half-way on Windows, and every tool call is blocked until you stop it and install again.
2. `pip install -U "boundkeep[web]"` (or without `[web]` if you do not use the page).
3. Run `boundkeep init` again wherever you ran it, with the same options; until you do, `boundkeep doctor` and the home page report the hook client's files as changed.
4. Double-click the icon, or run `boundkeep serve` as before, and then `boundkeep doctor`.

Your policy file is left as it is, and nothing is scanned until you turn the content scan on (see the README).

### Supported

- As in 0.3.0: Windows 11 (native) with the Claude Code VS Code extension and the interactive CLI, PowerShell as the shell tool; Python 3.11 or later.
- The content scan was tried on Windows 11 only. It passed a manual acceptance on 2026-12-23 in the Claude Code CLI, the VS Code extension and the desktop app, with the `int8` model file (`docs/manual-acceptance-m8.md`). The desktop app is still not a supported host: only these steps were tried there.

### Added

- **Content scan** (off by default): after the agent has read a documentation file with `Read`, the text can be scored by [ipiscan](https://github.com/JiachengWu591/ipi-guard), a detector that runs on your computer. A find adds one sentence to the end of the next question of that session, the mark `[ipiscan note at the end]` to its start (two of the hosts show a long reason in a box that scrolls), and a `scan` record to the audit log. Its result changes no decision. It stands still while a command is judged, because a busy computer can turn a refusal into a question in a very large project. It needs `pip install "boundkeep[scan]"`, a model you download yourself, `content_scan: {enabled: true}` in the policy and `boundkeep init` once more; `boundkeep doctor`, the home page and the log show whether documents are really scanned. See the README.
- New policy key `content_scan`. **A policy that has it cannot be read by 0.3.0 or older**: every call asks there until the key is removed again.

### Fixed

- When `claude` on PATH does not run, `boundkeep doctor` no longer says that boundkeep was tested with Claude Code 2.1.291 and 2.1.292 (the versions of October 2026). It says how to see why `claude` fails and where the tested versions are listed.

## [0.3.0] - 2026-12-21

An icon that opens everything, a home page that says whether the protection works, and Chinese as a second language of the page. The policy format and the decisions are those of 0.2.1, but for what is listed under "Changed".

### Upgrading from 0.2.1

1. Close your Claude Code sessions and stop `boundkeep serve` and `boundkeep web` (Ctrl+C) **first**. From 0.3.0 on there is also `boundkeep stop`.
2. `pip install -U "boundkeep[web]"` (or without `[web]` if you do not use the page).
3. Run `boundkeep init` again wherever you ran it, with the same options; until you do, `boundkeep doctor` and the home page report the hook client's files as changed.
4. On Windows: `boundkeep app --shortcut` once, then double-click the icon. Elsewhere, or if you prefer a terminal: `boundkeep serve` as before.

Your policy file is left as it is. It does not know the two new commands yet, so an agent that runs them is asked about, not denied, and the commands refuse to run inside Claude Code in any case. To get the new default rules, run `boundkeep init --reset-policy` or add `app` and `stop` to the `subcommand` list of `deny-boundkeep-state-commands`.

### Supported

- As in 0.2.1: Windows 11 (native) with the Claude Code VS Code extension and the interactive CLI, PowerShell as the shell tool; Python 3.11 or later.
- `boundkeep app`, the icon and the home page are for Windows only. They passed a manual acceptance with the Claude Code CLI on 2026-12-20; logging off Windows was not tried for real (`docs/manual-acceptance-m7.md`).

### Added

- **`boundkeep app`** (Windows): the first setup in the terminal, the daemon in the background without a window, and the web console in a window of its own. `boundkeep app --shortcut` puts an icon for it on the desktop and into the start menu. Closing the page leaves the protection on. See `docs/web.md` section 6.
- **`boundkeep stop`** ends the daemon, also one in the background. Until one runs again every tool call asks.
- **A home page**: whether the protection works, when it last checked a call, what it stopped today, and the command that helps when something is wrong. It says "Protected" only when every check was made and passed.
- The page and what the console says in the terminal are in **English or Chinese**: by default the display language of Windows, `--lang en` or `--lang zh` to choose. This applies to `boundkeep web` too.
- Built-in rules for the icon: `protect-guard-shortcut` denies writing to it or to a file with its name, and `ask-desktop-launchers` asks before anything that a double click starts is put on the desktop itself, or anything at all into the start menu, whatever its name. Using the desktop itself as a project folder therefore asks more often; a folder on it does not.
- `boundkeep doctor` warns when the managed settings in the registry cannot be read; they can switch hooks off, and it used to say nothing.

### Changed

- The log viewer and the console are one page with tabs (home, questions, rules, log). Looking at the log no longer costs the unlock. Questions of one session stand under one heading; each is still answered by itself. The address `/control` leads to the page.
- The default and the strict policy deny the agent `boundkeep app` and `boundkeep stop`.
- `boundkeep mode <mode>`, `init` and `uninstall` refuse to run in a process Claude Code started, as `trust` and `policy` do already. Run them in your own terminal, not with `!` inside Claude Code.
- The built-in rule `protect-guard-code` also covers the standard library and the start-up files of the Python that runs the hook (not `site-packages`): one broken file there ends every hook with an error, which Claude Code takes for no objection.
- A console that was locked for good counts as open until its window is closed, so the LLM audit stays paused until then; it used to come back after ten seconds.

### Fixed

- The web console no longer becomes useless when the computer sleeps for more than ten seconds (in 0.2.0 and 0.2.1 it had to be started again).
- One Ctrl+C ends `boundkeep web` while its page is open; it used to wait for the page.
- Tool calls that went by while the daemon was stopped are no longer forgotten. If a session read a web page in that time, its `pytest` in a trusted project was not asked about after the restart; now it is (the hook leaves a note in `~/.boundkeep/missed/`, without the command or the address).
- `boundkeep doctor` looks at every place of an administrator's settings that the documentation of Claude Code names (the copy of server-managed settings, both registry keys, `managed-settings.d`), and knows a third key that keeps hooks from running, `strictPluginOnlyCustomization`.
- `python -Im boundkeep ...` and other options written together are recognised as `boundkeep`, so the rules for its commands apply.
- `boundkeep uninstall` no longer says that open sessions lost their protection when it removed nothing, or when another install still covers them. It names every other place that has boundkeep's hooks, with the command that removes them. Without `--scope user` it looks at the current project only, and `boundkeep app` installs for every folder by default, so the old message was easy to get.

## [0.2.1] - 2026-12-17

A small release: a log that is readable in `audit-only` mode, a `doctor` that no longer hangs on a wrapped `claude` or `git`, and a user guide in Chinese. The shipped policies, the policy format and every decision are those of 0.2.0.

### Upgrading from 0.2.0

The same steps as before, in this order: close your Claude Code sessions and stop `boundkeep serve` and `boundkeep web` (Ctrl+C); `pip install -U boundkeep` (or `pipx upgrade boundkeep`); run `boundkeep init` again wherever you ran it, with the same options (until you do, `boundkeep doctor` reports the hook client's files as changed); start `boundkeep serve` and run `boundkeep doctor`. On Windows an upgrade while the daemon runs stops half-way, and every tool call is blocked until you stop the daemon and install again. Your policy file is left as it is.

### Supported

- As in 0.2.0: Windows 11 (native) with the Claude Code VS Code extension and the interactive CLI, PowerShell as the shell tool; Python 3.11 or later.

### Changed

- In `audit-only` mode `boundkeep log` now shows what `enforce` would have answered, `would ask` or `would deny`; before, every call was `none`, and only `--json` and the web viewer told them apart. `--json` and the log file are unchanged.

### Documentation

- A user guide in Chinese, `README.zh-CN.md`. `README.md` now also says how to change the rules, what to do when something is blocked by mistake, how to turn the LLM audit on, how to read the log in `audit-only` mode, and that the daemon has to be started by hand every time.

### Fixed

- `boundkeep doctor` no longer hangs when `claude` or `git` is a wrapper (a version manager's shim, an npm `claude.cmd`) whose child does not end. Its limit of 20 seconds now holds for everything the program started; before, it waited for the child. `boundkeep init` runs the interpreter the same way when it checks it.

## [0.2.0] - 2026-12-15

The web console: answer Claude Code's questions and add policy rules on a local page. It is off unless you turn it on. The shipped policies are those of 0.1.0, and a policy written for 0.1.0 works as it is; the format only gains two optional keys.

### Upgrading from 0.1.0

1. Close your Claude Code sessions and stop `boundkeep serve` and `boundkeep web` (Ctrl+C) **first**. On Windows a running `boundkeep` keeps its own program file open: the upgrade then stops half-way, boundkeep does not start, and its hooks block every tool call. If that happened, stop the daemon and install again.
2. `pip install -U boundkeep` (or `pipx upgrade boundkeep`).
3. Run `boundkeep init` again wherever you ran it, with the same options: the hook client's files are new, and `boundkeep doctor` reports them as changed until you do. Your policy file is left as it is. Add `--web-approval` if you want to answer questions on the web page.
4. Start `boundkeep serve` again and run `boundkeep doctor`.

### Supported

- As in 0.1.0: Windows 11 (native) with the Claude Code VS Code extension and the interactive CLI, PowerShell as the shell tool. The web console passed a manual acceptance in both on 2026-12-14 (Claude Code 2.1.346 and 2.1.335, `docs/manual-acceptance-m6.md`).
- Python 3.11 or later. The full test suite has passed in CI on Windows with Python 3.11, 3.12 and 3.13; later versions have not been tested.
- LLM backends: no change.

### Added

- **Web console** (optional, off by default): `boundkeep web --control` lets you answer Claude Code's confirmation dialogs on a local page and add policy rules there. It needs `boundkeep init --web-approval` (a PermissionRequest hook, and a PostToolUse hook for every tool), a person at a terminal, and the running daemon; codes shown on the page are typed into that terminal. A browser or desktop tool used in any session that has the hooks locks it, and so does a tool call that boundkeep cannot read; an MCP tool it does not know, or one that can use a terminal, locks it until you type a new code. Open it in a browser that no agent has driven. It does not cover `claude -p`. See `docs/web.md` section 5 and `docs/web-threat-model.md`.
- Policy keys `web_console.lock_tools` (more tools that lock the web console) and `web_console.no_lock_tools` (MCP tools that cannot reach your browser or desktop and need not lock it).

### Changed

- Every command that writes the policy file (`mode`, `trust`, `policy`, `init --reset-policy`) takes a lock and refuses when the file changed since it was read.
- `boundkeep policy check --apply`, `add` and `undo` write to the audit log before they change the policy, and change nothing when they cannot.
- The web log viewer also spells out characters that Python calls printable but nobody can see (U+034F, variation selectors, Hangul fillers, the blank Braille pattern).
- One more built-in rule, `no-console-key-read`. In a policy that has no other read protection, reading a very large directory recursively can now ask instead of being allowed. Reading your whole home directory recursively (`grep -r x ~`, `Grep` without a `glob` in a session started there) is now denied, because `~/.boundkeep/console.key` is in it; it used to ask, or to be denied when the directory held `.ssh` or the like. Name the directory you need instead.
- `boundkeep policy check`, `add` and `undo` point out characters that can pass for ASCII ones in a rule's conditions and in tests, and `undo` shows the rules it takes away.

### Fixed

- A policy rule with the name of a built-in rule (`protect-guard-code` and others) no longer replaces it. In 0.1.0 such a rule, whatever it said, turned the protection of boundkeep's own files from deny into ask. The default policies do not use these names; `boundkeep policy` now refuses them and `boundkeep doctor` asks you to rename such a rule.
- The audit log no longer mistakes text that ends with a NUL, digits and a NUL for its own "truncated" mark.
- The package's page on PyPI links to the repository, the changelog and the issues.

### Known limitations

- Those of 0.1.0 still hold: boundkeep is not a sandbox; Claude Code's confirmation box does not show boundkeep's reason (the web console does); without an LLM backend every gray-area call asks you; a shell command larger than 32 KiB is denied without being checked.
- The web console is claimed for Windows only, like the rest. A session in a folder without boundkeep's hooks, or another program that drives your browser, cannot lock it: do not let an agent use a browser while the console runs (`docs/web-threat-model.md`).

## [0.1.0] - 2026-12-11

The first release. boundkeep checks every Claude Code tool call before it runs and answers allow, ask or deny. It works without any LLM.

### Supported

- Windows 11 (native) with the Claude Code VS Code extension and the interactive CLI, PowerShell as the shell tool: manual acceptance of milestones M0, M1 and M1b in October 2026 (from Claude Code 2.1.292), automated smoke runs through the CLI engine up to 2.1.335 (`docs/platforms.md`, `docs/hook-behavior.md`). Other platforms, hosts and shells are design goals, not claims.
- Python 3.11 or later is required. The full test suite has passed in CI on Windows with Python 3.11, 3.12 and 3.13, and the release workflow installs the wheel on all three before it uploads; later versions have not been tested.
- One LLM backend has passed the contract tests and a real run: DeepSeek `deepseek-flash` with thinking disabled, through the OpenAI-compatible API (`docs/llm-backends.md`).

### Added

- **Hook and daemon.** `boundkeep-hook`, a standard-library-only hook client, sends each event to a resident daemon (`boundkeep serve`) over a named pipe that only the current user can open (a Unix socket with mode 0600 on POSIX). Everything that goes wrong (daemon down, timeout, unreadable event) answers ask, never allow.
- **Setup and checks.** `boundkeep init` registers the hooks and writes the default policy; `boundkeep uninstall` removes exactly what `init` added, and puts a settings file that existed before back byte for byte when nothing else in it changed; `boundkeep doctor` checks the hook entries, the daemon, the policy and settings that would switch the gate off silently.
- **Rules.** A YAML policy (`policies/default.yaml`, and the stricter `policies/strict.yaml`) over a normalized view of each call: a conservative Bash parser, PowerShell parsed by a resident Windows PowerShell helper that never runs the command, path and host canonicalization. `boundkeep test` runs the policy's own regression cases; `boundkeep explain` shows how a call is read and judged.
- **Session state.** Taint tracking: after a session reads web pages, search results, MCP output or network command output, dev tools ask again; projects such a session wrote to stay marked until you run `boundkeep taint clear`. `boundkeep trust add` lists projects whose test and lint tools may run without asking.
- **Optional LLM audit.** Gray-area calls can be sent, after redaction and a send gate, to an OpenAI-compatible backend with your own key (`BOUNDKEEP_LLM_API_KEY`); code, not the model, computes the final verdict, and a session stops sending new requests after the audit refuses a few. `boundkeep llm check` tests the backend.
- **Policy from a sentence.** `boundkeep policy prompt | check | add | undo | history`: a proposal can only add rules and tests; it is checked, tested and replayed before you type `yes`.
- **Audit log.** Every decision goes to `~/.boundkeep/logs/audit.jsonl` (redacted, rotated); `boundkeep log` reads it, `boundkeep mode audit-only` records decisions without enforcing them.
- **Read-only web log viewer** (optional, `pip install "boundkeep[web]"`): `boundkeep web` serves the live event stream, session timelines and counts on 127.0.0.1 behind a one-time login link (`docs/web.md`).
- **Evaluation.** A dataset of attacks and normal actions, the evaluation framework and `eval/report.md` with the numbers the README quotes (`docs/eval-methodology.md`).

### Known limitations

- Not a sandbox: hooks run with your privileges, and the goal is to raise the cost of an attack, not to make one impossible (`docs/threat-model.md`).
- Claude Code's confirmation box does not show boundkeep's reason for an ask; read it with `boundkeep log` or the web viewer.
- Without an LLM backend every gray-area call asks you; on Windows, start with `boundkeep mode audit-only`.
- A Bash or PowerShell command larger than 32 KiB is denied without being checked (it could otherwise take longer than the daemon's deadline); write large files with the Write tool.
- LLM results hold only for the backend, model and settings they were measured with.
