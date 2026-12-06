# Contributing to predeploy-guard

Thank you for contributing!

## Local Development

```bash
bun install
bun run typecheck
bun run build
bun test
```

## Adding a Rule

1. Add or extend a rule module in `src/rules/`.
2. Ensure every finding returns accurate 1-based `line` numbers, redacted snippets (never print full raw secret literals), clear `why`, and actionable `fix` text.
3. Add **both** a vulnerable positive test case and a safe negative test case in `tests/` so false positives stay near zero.
4. Run `bun run typecheck && bun run build && bun test` before opening a pull request.
