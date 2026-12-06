import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs, shouldFail } from '../src/cli.js';
import { formatSarif } from '../src/formatters/sarif.js';
import { scanDirectory } from '../src/scanner.js';

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'predeploy-guard-'));
  tempDirs.push(root);
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = path.join(root, relPath);
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, content, 'utf8');
  }
  return root;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('scanDirectory — vulnerable positive cases', () => {
  test('flags public LLM endpoint without auth, rate limit, or max_tokens', () => {
    const dir = createTempRepo({
      'app/api/chat/route.ts': `
        import OpenAI from 'openai';
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const { prompt } = await req.json();
          const res = await openai.chat.completions.create({
            model: 'gpt-4o-mini',
            messages: [{ role: 'user', content: prompt }],
          });
          return Response.json(res);
        }
      `,
    });

    const result = scanDirectory({ targetDir: dir });
    const ids = result.findings.map((f) => f.ruleId);
    expect(ids).toContain('PG-AI-001');
    expect(ids).toContain('PG-AI-002');
    expect(ids).toContain('PG-AUTH-002');
  });

  test('flags unverified Stripe webhook and client-controlled checkout amount', () => {
    const dir = createTempRepo({
      'src/app/api/stripe/webhook/route.ts': `
        export async function POST(req: Request) {
          const event = await req.json();
          if (event.type === 'checkout.session.completed') {
            return Response.json({ ok: true });
          }
          return Response.json({ ignored: true });
        }
      `,
      'src/app/api/checkout/route.ts': `
        import Stripe from 'stripe';
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        export async function POST(req: Request) {
          const user = await supabase.auth.getUser();
          if (!user) return Response.json({ error: 'unauthorized' }, { status: 401 });
          const body = await req.json();
          const session = await stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: [{ price_data: { unit_amount: body.amount, currency: 'usd', product_data: { name: 'Pro' } }, quantity: 1 }],
          });
          return Response.json({ url: session.url });
        }
      `,
    });

    const result = scanDirectory({ targetDir: dir });
    const ids = result.findings.map((f) => f.ruleId);
    expect(ids).toContain('PG-PAY-001');
    expect(ids).toContain('PG-PAY-002');
  });

  test('flags supabase.auth.getSession() in server code and exposed client secrets', () => {
    const dir = createTempRepo({
      'src/app/api/profile/route.ts': `
        export async function GET() {
          const { data } = await supabase.auth.getSession();
          return Response.json(data);
        }
      `,
      '.env.local': `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=super-secret\n`,
      'src/components/AdminCard.tsx': `
        'use client';
        export function AdminCard() {
          return <div>{process.env.STRIPE_SECRET_KEY}</div>;
        }
      `,
    });

    const result = scanDirectory({ targetDir: dir });
    const sec002 = result.findings.filter((f) => f.ruleId === 'PG-SEC-002');
    expect(result.findings.some((f) => f.ruleId === 'PG-AUTH-001')).toBe(true);
    expect(sec002.length).toBe(2);
  });

  test('flags hardcoded keys and redacts snippet', () => {
    const fakeKey = 'sk-proj-' + 'AbCdEf1234567890GhIjKlMnOpQrStUvWx';
    const dir = createTempRepo({
      'server/config.ts': `export const key = "${fakeKey}";\n`,
    });

    const result = scanDirectory({ targetDir: dir });
    const finding = result.findings.find((f) => f.ruleId === 'PG-SEC-001');
    expect(finding).toBeDefined();
    expect(finding?.snippet).toContain('***REDACTED***');
    expect(finding?.snippet).not.toContain('GhIjKlMnOpQrStUvWx');
  });

  test('flags SQL tables missing RLS, permissive policies, and open firestore rules', () => {
    const dir = createTempRepo({
      'supabase/migrations/001_init.sql': `
        CREATE TABLE orders (id uuid primary key, total int);
        CREATE POLICY "all_access" ON profiles FOR ALL TO anon USING (true);
      `,
      'firestore.rules': `
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            match /{document=**} {
              allow read, write: if true;
            }
          }
        }
      `,
    });

    const result = scanDirectory({ targetDir: dir });
    const db001 = result.findings.filter((f) => f.ruleId === 'PG-DB-001');
    const db002 = result.findings.filter((f) => f.ruleId === 'PG-DB-002');
    expect(db001.length).toBe(2);
    expect(db002.length).toBe(1);
  });

  test('flags disabled TLS verification and wildcard CORS with credentials', () => {
    const dir = createTempRepo({
      'server/index.ts': `
        process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
        app.use(cors({ origin: '*', credentials: true }));
      `,
    });

    const result = scanDirectory({ targetDir: dir });
    const ids = result.findings.map((f) => f.ruleId);
    expect(ids).toContain('PG-NET-001');
    expect(ids).toContain('PG-NET-002');
  });
});

describe('scanDirectory — safe negative cases (no false positives)', () => {
  test('passes cleanly on properly secured app', () => {
    const dir = createTempRepo({
      '.env.example': `OPENAI_API_KEY=your_key_here\n`,
      'app/api/chat/route.ts': `
        import OpenAI from 'openai';
        const openai = new OpenAI();
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: 'Unauthorized' }, { status: 401 });
          await ratelimit.limit(user.id);
          const { prompt } = await req.json();
          const res = await openai.chat.completions.create({
            model: 'gpt-4o-mini',
            max_tokens: 500,
            messages: [{ role: 'user', content: prompt }],
          });
          return Response.json(res);
        }
      `,
      'app/api/stripe/webhook/route.ts': `
        import Stripe from 'stripe';
        export async function POST(req: Request) {
          const sig = req.headers.get('stripe-signature')!;
          const raw = await req.text();
          const event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);
          return Response.json({ received: event.id });
        }
      `,
      'app/api/checkout/route.ts': `
        export async function POST(req: Request) {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return Response.json({ error: 'Unauthorized' }, { status: 401 });
          const { planId } = await req.json();
          const session = await stripe.checkout.sessions.create({
            mode: 'subscription',
            line_items: [{ price: SERVER_PRICES[planId], quantity: 1 }],
          });
          return Response.json({ url: session.url });
        }
      `,
      'supabase/migrations/001_safe.sql': `
        CREATE TABLE orders (id uuid primary key, user_id uuid);
        ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "owner_select" ON orders FOR SELECT USING (auth.uid() = user_id);
      `,
      'firestore.rules': `
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            match /users/{userId} {
              allow read, write: if request.auth != null && request.auth.uid == userId;
            }
          }
        }
      `,
    });

    const result = scanDirectory({ targetDir: dir });
    expect(result.findings).toEqual([]);
  });

  test('respects ignoreRules option', () => {
    const dir = createTempRepo({
      'app/api/health/route.ts': `export async function POST() { return Response.json({ ok: true }); }`,
      'server/tls.ts': `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';`,
    });

    const result = scanDirectory({
      targetDir: dir,
      ignoreRules: new Set(['PG-NET-001']),
    });
    expect(result.findings).toEqual([]);
  });

  test('passes cleanly when scanning predeploy-guard repository itself (dogfood)', () => {
    const repoRoot = path.resolve(import.meta.dir, '..');
    const result = scanDirectory({ targetDir: repoRoot });
    expect(result.findings).toEqual([]);
  });

  test('does not false-positive on rate-limited stateless POST analyze routes', () => {
    const dir = createTempRepo({
      'app/api/analyze-text/route.ts': `
        export async function POST(req: Request) {
          const rl = await checkAnalyzeRateLimit('1.2.3.4');
          if (!rl.allowed) return Response.json({ error: 'rate limit' }, { status: 429 });
          return Response.json({ tokens: [] });
        }
      `,
    });
    const result = scanDirectory({ targetDir: dir });
    expect(result.findings).toEqual([]);
  });
});

describe('SARIF and CLI helpers', () => {
  test('outputs valid SARIF 2.1.0 structure', () => {
    const dir = createTempRepo({
      'server/tls.ts': `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';`,
    });
    const result = scanDirectory({ targetDir: dir });
    const sarif = JSON.parse(formatSarif(result)) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
    };

    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.name).toBe('predeploy-guard');
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe('PG-NET-001');
  });

  test('parseArgs and shouldFail handle flags cleanly', () => {
    const opts = parseArgs([
      './apps/web',
      '--format',
      'sarif',
      '--fail-on',
      'critical',
      '--ignore-rule',
      'PG-AI-002,PG-NET-001',
    ]);
    expect(opts.targetDir).toBe('./apps/web');
    expect(opts.format).toBe('sarif');
    expect(opts.failOn).toBe('critical');
    expect(opts.ignoreRules?.has('PG-AI-002')).toBe(true);
    expect(opts.ignoreRules?.has('PG-NET-001')).toBe(true);

    expect(shouldFail('critical', [{ severity: 'high' }])).toBe(false);
    expect(shouldFail('high', [{ severity: 'high' }])).toBe(true);
    expect(shouldFail('none', [{ severity: 'critical' }])).toBe(false);
  });
});
