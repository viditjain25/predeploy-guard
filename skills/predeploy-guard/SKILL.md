---
name: predeploy-guard
description: Run a deterministic pre-deploy security, auth, payment-webhook, and AI-spend leak audit before shipping or deploying full-stack web or AI-built applications.
---

# predeploy-guard

Use this skill before deploying, merging release PRs, or completing full-stack features involving API routes, auth, payments, database rules, or LLM calls.

## Workflow

1. Run the deterministic audit locally in JSON mode:
   ```bash
   npx predeploy-guard . --format json --fail-on high
   ```
   (If running inside a repo where `predeploy-guard` is installed locally, `bunx predeploy-guard` or `node dist/cli.js` works identically.)

2. Inspect every returned finding by `severity` (`critical` first, then `high`, `medium`):
   * **`PG-AI-001` / `PG-AI-002`**: Add server auth + per-user/IP rate limiting and explicit `max_tokens` / `maxOutputTokens` caps on LLM endpoints.
   * **`PG-PAY-001` / `PG-PAY-002`**: Verify webhook cryptographic signatures (`constructEvent` / `validateWebhookSignature` / HMAC `timingSafeEqual`) using the raw body, and derive checkout prices on the server instead of trusting request body amounts.
   * **`PG-AUTH-001` / `PG-AUTH-002`**: Replace `supabase.auth.getSession()` in server routes with `supabase.auth.getUser()`, and enforce auth guards on API mutation routes.
   * **`PG-SEC-001` / `PG-SEC-002`**: Rotate hardcoded keys immediately and ensure server secrets never use `NEXT_PUBLIC_`, `VITE_`, or `EXPO_PUBLIC_` prefixes or client-component imports.
   * **`PG-DB-001` / `PG-DB-002`**: Enable Row Level Security (`ENABLE ROW LEVEL SECURITY`) with owner-scoped policies on SQL tables and lock down `if true` Firestore/Storage write rules.
   * **`PG-NET-001` / `PG-NET-002`**: Re-enable TLS certificate validation and replace `*` CORS origins when credentials are enabled.

3. Re-run `npx predeploy-guard . --format text` until `critical` and `high` counts are `0`.
