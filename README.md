# predeploy-guard

Zero-dependency local pre-deploy auditor for **AI-spend leaks, auth gaps, payment webhook flaws, leaked secrets, and Supabase/Firebase rules**—built for full-stack apps and coding agents (`CLI + SARIF + Agent Skill`).

No cloud upload. Runs locally in milliseconds.

## Why?

Modern full-stack & AI-assisted codebases routinely ship with quiet production disasters that generic linters miss:
- Public `/api/chat` or `/api/generate` routes calling OpenAI/Anthropic/Gemini with **no auth, no rate limit, and no `max_tokens` cap**
- Stripe / Razorpay / LemonSqueezy webhook handlers parsing `req.json()` **without verifying signatures**
- Checkout endpoints reading `amount` / `price` straight from `req.body`
- Server routes calling `supabase.auth.getSession()` instead of `getUser()`
- `SUPABASE_SERVICE_ROLE_KEY` or `STRIPE_SECRET_KEY` exposed via `NEXT_PUBLIC_` / `VITE_` / `'use client'`
- SQL migrations missing `ENABLE ROW LEVEL SECURITY` or shipping `USING (true)` write policies
- `firestore.rules` allowing `if true` writes

## Quick Start

```bash
npx predeploy-guard .
```

### Options

```text
predeploy-guard [targetDir] [options]

Options:
  --format <text|json|sarif>   Output format (default: text)
  --fail-on <level>            critical | high | medium | low | none (default: high)
  --ignore-rule <ruleId>       Skip a rule ID (repeatable or comma-separated)
  -h, --help                   Show help
  -v, --version                Show version
```

### Agent Skill (`Claude Code`, `Codex`, `Cursor`, `OpenCode`, `Gemini CLI`)

Copy or link [`skills/predeploy-guard/SKILL.md`](./skills/predeploy-guard/SKILL.md) into your agent's skills directory so your coding agent runs `npx predeploy-guard . --format json` automatically before deployment.

### GitHub Actions (SARIF Code Scanning)

```yaml
- name: Run predeploy-guard
  run: npx predeploy-guard . --format sarif --fail-on none > predeploy.sarif

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: predeploy.sarif
```

## Implemented Rules

| Rule ID | Severity | What it catches |
| :--- | :---: | :--- |
| `PG-AI-001` | `critical` | Public LLM API endpoint with no auth check or rate limit |
| `PG-AI-002` | `medium` | LLM invocation missing `max_tokens` / `maxOutputTokens` cap |
| `PG-PAY-001` | `critical` | Payment webhook route parsing body without signature verification |
| `PG-PAY-002` | `critical` | Checkout/order creation using `amount`/`price` from request body |
| `PG-AUTH-001` | `high` | Server route using `supabase.auth.getSession()` instead of `getUser()` |
| `PG-AUTH-002` | `high` | Next.js App Router mutation handler (`POST`/`PUT`/`PATCH`/`DELETE`) missing auth check |
| `PG-SEC-001` | `critical` | Committed live provider keys (`sk-proj-`, `sk-ant-api`, `sk_live_`, `ghp_`, `AKIA`) |
| `PG-SEC-002` | `critical` | Server-only env secret exposed via public client prefix or client component |
| `PG-DB-001` | `high`/`critical` | SQL `CREATE TABLE` missing RLS or permissive `USING (true)` write policy |
| `PG-DB-002` | `critical` | Firestore/Storage rules allowing unauthenticated public writes (`if true`) |
| `PG-NET-001` | `high` | Disabled TLS validation (`NODE_TLS_REJECT_UNAUTHORIZED=0` / `verify=False`) |
| `PG-NET-002` | `high` | Wildcard CORS `origin: '*'` paired with `credentials: true` |

## Contributing

Contributions for new framework adapters, provider secret patterns, and false-positive hardening tests are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE)
