**What changes, and why**

**Spec**
Which section of `PROJECT_SPEC.md` this follows or changes (behavior changes update the spec first).

**Checks**
- [ ] Tests added or updated (new rules also get `tests:` cases in the policy)
- [ ] `uv run pytest` for the affected test files, `uv run ruff check .`, `uv run mypy`
- [ ] Errors and unreadable input still end in ask or deny, never allow
- [ ] No numbers in docs that do not come from `eval/report.md`; no secrets, real logs or `.env` files
