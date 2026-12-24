# Contributing

Thanks for looking at boundkeep. It is a security tool, so the bar is evidence: every change comes with tests, and claims come with measurements.

## Set up

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```
uv sync --extra web          # the web viewer's dependencies are needed by its tests
uv run pytest -q             # no network, no API keys; live tests are skipped unless --live is given
uv run ruff check . ; uv run ruff format --check .
uv run mypy                  # strict, checks src/
uv run mypy --platform linux # CI checks on Linux; on Linux, run it with --platform win32
```

On Windows, run the tests from PowerShell. The full suite is large (tens of thousands of cases, over an hour); while working, run the test files for the part you change.

## How changes are made

- **The spec comes first.** `PROJECT_SPEC.md` is the source of truth. To change behavior, change the spec, then the code; the commit or pull request says which section and why.
- **Rules need tests.** A new rule, match field or verdict path comes with unit tests and cases in the policy's `tests:` list (`boundkeep test` runs them). Rules need a reason that stands on its own: do not write rules for the evaluation dataset.
- **Fail closed.** Any error, timeout or input that cannot be read must end in ask (or deny), never allow. The hook client exits with 0 and a valid decision, or 2.
- **Encodings.** Open text files with an explicit `encoding="utf-8"`; the hook client reads and writes bytes. Windows with a non-UTF-8 code page is a supported setup.
- **No numbers without data.** Block rates, false-positive rates, latency and cost in the README or docs come only from `eval/report.md`.
- **No secrets.** Never commit keys, `.env` files or real audit logs. The LLM key is read only from the environment variable the policy names.
- **New LLM backends** pass the same contract tests (`tests/contract`) and a real run before they are listed as supported.

## Reporting problems

- Security issues: see `SECURITY.md` (private report, not a public issue).
- A safe command that is blocked or asked about too often, or a dangerous one that is not: open an issue with the command, the shell tool and the output of `boundkeep explain`.

## Licence

By contributing you agree that your contribution is licensed under the MIT licence of this repository.
