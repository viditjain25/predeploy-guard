import type { FileEntry, Finding, Rule } from '../types.js';
import {
  AUTH_CHECK_PATTERNS,
  RATE_LIMIT_PATTERNS,
  findMatch,
  hasAnyPattern,
  isCodeFile,
  isTestOrFixtureFile,
  isWebhookFile,
} from './helpers.js';

const SUPABASE_GET_SESSION = /\.auth\.getSession\s*\(/;
const NEXT_APP_API_ROUTE = /(^|\/)app\/api\/.*\/route\.(ts|js|mjs|cjs)$/i;
const MUTATION_EXPORT = /export\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b/;
const PUBLIC_ALLOWLIST_PATH =
  /\/api\/(auth|login|signin|signup|register|logout|health|ping|public|contact|waitlist|newsletter)\b/i;
const CAPTCHA_VERIFY_PATTERNS: readonly RegExp[] = [
  /turnstile/i,
  /recaptcha/i,
  /hcaptcha/i,
  /\bverifyCaptcha\b/i,
];
const DB_WRITE_PATTERNS: readonly RegExp[] = [
  /\.(insert|update|upsert|delete|create|save)\s*\(/,
  /\b(setDoc|addDoc|updateDoc|deleteDoc)\s*\(/,
  /prisma\.[a-zA-Z_]+\.(create|update|upsert|delete)/,
];

export const authRules: Rule[] = [
  {
    id: 'PG-AUTH-001',
    category: 'auth',
    severity: 'high',
    title: 'Server code trusts supabase.auth.getSession() instead of getUser()',
    description:
      'In server/API routes, getSession() reads session data from cookies without revalidating the JWT with Supabase Auth.',
    appliesTo: (file: FileEntry) => {
      if (!isCodeFile(file) || isTestOrFixtureFile(file)) {
        return false;
      }
      const lower = file.relativePath.toLowerCase();
      return (
        lower.includes('/api/') ||
        lower.includes('server') ||
        lower.includes('middleware') ||
        lower.includes('actions')
      );
    },
    scan: (file: FileEntry): Finding[] => {
      if (!SUPABASE_GET_SESSION.test(file.content)) {
        return [];
      }
      const match = findMatch(file.lines, [SUPABASE_GET_SESSION]);
      return [
        {
          ruleId: 'PG-AUTH-001',
          category: 'auth',
          severity: 'high',
          title: 'Server code trusts supabase.auth.getSession() instead of getUser()',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Supabase explicitly warns that getSession() on the server relies on unverified storage/cookie payloads and can be spoofed.',
          fix: 'Replace supabase.auth.getSession() with await supabase.auth.getUser() for server-side authorization checks.',
        },
      ];
    },
  },
  {
    id: 'PG-AUTH-002',
    category: 'auth',
    severity: 'high',
    title: 'API mutation handler lacks visible auth check',
    description:
      'Next.js App Router POST/PUT/PATCH/DELETE route has no recognizable session, JWT, API-key, or webhook verification.',
    appliesTo: (file: FileEntry) =>
      NEXT_APP_API_ROUTE.test(file.relativePath) &&
      !isTestOrFixtureFile(file) &&
      !isWebhookFile(file) &&
      !PUBLIC_ALLOWLIST_PATH.test(file.relativePath),
    scan: (file: FileEntry): Finding[] => {
      if (!MUTATION_EXPORT.test(file.content)) {
        return [];
      }
      if (hasAnyPattern(file.content, AUTH_CHECK_PATTERNS)) {
        return [];
      }
      const hasAbuseProtection =
        hasAnyPattern(file.content, RATE_LIMIT_PATTERNS) ||
        hasAnyPattern(file.content, CAPTCHA_VERIFY_PATTERNS);
      const writesDatabase = hasAnyPattern(file.content, DB_WRITE_PATTERNS);
      if (hasAbuseProtection && !writesDatabase) {
        return [];
      }
      const match = findMatch(file.lines, [MUTATION_EXPORT]);
      return [
        {
          ruleId: 'PG-AUTH-002',
          category: 'auth',
          severity: 'high',
          title: 'API mutation handler lacks visible auth check',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Unauthenticated mutation routes let anyone create, modify, or delete backend records directly.',
          fix: 'Verify the caller session/token at the top of the handler (or explicitly add an auth/signature check before mutating state).',
        },
      ];
    },
  },
];
