# Changelog

All notable changes to boundkeep are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the policy format or the defaults; the entry says so when it does.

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
