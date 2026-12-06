import type { FileEntry, Finding, Rule } from '../types.js';
import {
  findMatch,
  isClientContextFile,
  isTestOrFixtureFile,
  redactLiteralSecrets,
} from './helpers.js';

const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'OpenAI API key', regex: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'Anthropic API key', regex: /\bsk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'Stripe live secret key', regex: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/ },
  { name: 'GitHub classic PAT', regex: /\bghp_[A-Za-z0-9]{25,}\b/ },
  { name: 'GitHub fine-grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: 'AWS access key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
];

const PLACEHOLDER_HINT = /(example|placeholder|your[_-]?key|dummy|changeme|xxxx|redacted)/i;

const SERVER_ONLY_ENV_NAMES = [
  'SUPABASE_SERVICE_ROLE_KEY',
  'STRIPE_SECRET_KEY',
  'STRIPE_WEBHOOK_SECRET',
  'RAZORPAY_KEY_SECRET',
  'FIREBASE_PRIVATE_KEY',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'RESEND_API_KEY',
  'DATABASE_URL',
];

const CLIENT_PUBLIC_PREFIX_REGEX = new RegExp(
  `\\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|PUBLIC)_(?:${SERVER_ONLY_ENV_NAMES.join('|')})\\b`,
);
const SERVER_ENV_REF_REGEX = new RegExp(`\\b(?:${SERVER_ONLY_ENV_NAMES.join('|')})\\b`);

export const secretsAndDbRules: Rule[] = [
  {
    id: 'PG-SEC-001',
    category: 'secrets-db',
    severity: 'critical',
    title: 'Hardcoded live API key or secret token detected',
    description: 'High-confidence provider credential literal committed in repository files.',
    appliesTo: (file: FileEntry) => {
      const lower = file.relativePath.toLowerCase();
      if (isTestOrFixtureFile(file)) {
        return false;
      }
      return (
        !lower.endsWith('.env.example') &&
        !lower.endsWith('.env.sample') &&
        !lower.endsWith('.env.template')
      );
    },
    scan: (file: FileEntry): Finding[] => {
      const findings: Finding[] = [];
      for (let i = 0; i < file.lines.length; i++) {
        const line = file.lines[i] ?? '';
        if (PLACEHOLDER_HINT.test(line)) {
          continue;
        }
        for (const { name, regex } of SECRET_PATTERNS) {
          if (regex.test(line)) {
            const snippet = redactLiteralSecrets(line.trim());
            findings.push({
              ruleId: 'PG-SEC-001',
              category: 'secrets-db',
              severity: 'critical',
              title: `Hardcoded ${name} detected`,
              file: file.relativePath,
              line: i + 1,
              snippet: snippet.length > 140 ? `${snippet.slice(0, 137)}...` : snippet,
              why: 'Committed live credentials can be extracted immediately from Git history or client bundles.',
              fix: 'Revoke and rotate the credential immediately, then load it exclusively via server-side environment variables.',
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'PG-SEC-002',
    category: 'secrets-db',
    severity: 'critical',
    title: 'Server-only secret exposed to client bundle',
    description:
      'Server privilege key uses a public client prefix (NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_) or is referenced inside a client component.',
    appliesTo: (file: FileEntry) => !isTestOrFixtureFile(file),
    scan: (file: FileEntry): Finding[] => {
      if (CLIENT_PUBLIC_PREFIX_REGEX.test(file.content)) {
        const match = findMatch(file.lines, [CLIENT_PUBLIC_PREFIX_REGEX]);
        return [
          {
            ruleId: 'PG-SEC-002',
            category: 'secrets-db',
            severity: 'critical',
            title: 'Server-only secret prefixed for public client exposure',
            file: file.relativePath,
            line: match.line,
            snippet: match.snippet,
            why: 'Variables prefixed with NEXT_PUBLIC_, VITE_, or EXPO_PUBLIC_ are bundled directly into browser/mobile JavaScript visible to every user.',
            fix: 'Remove the public prefix and access this secret strictly inside server-side API routes or Edge Functions.',
          },
        ];
      }

      if (isClientContextFile(file) && SERVER_ENV_REF_REGEX.test(file.content)) {
        const match = findMatch(file.lines, [SERVER_ENV_REF_REGEX]);
        return [
          {
            ruleId: 'PG-SEC-002',
            category: 'secrets-db',
            severity: 'critical',
            title: 'Server-only secret referenced inside client component',
            file: file.relativePath,
            line: match.line,
            snippet: match.snippet,
            why: 'Referencing server admin secrets inside client UI modules leaks credentials or breaks server isolation.',
            fix: 'Move the privileged call behind a server route/action and pass only non-sensitive response data to the client.',
          },
        ];
      }

      return [];
    },
  },
  {
    id: 'PG-DB-001',
    category: 'secrets-db',
    severity: 'high',
    title: 'SQL migration creates table without Row Level Security or with wide-open policy',
    description:
      'Supabase/Postgres SQL creates tables without ENABLE ROW LEVEL SECURITY or defines permissive USING (true) write/all policies.',
    appliesTo: (file: FileEntry) =>
      file.relativePath.toLowerCase().endsWith('.sql') && !isTestOrFixtureFile(file),
    scan: (file: FileEntry): Finding[] => {
      const findings: Finding[] = [];
      const createTableMatches = [...file.content.matchAll(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(;]+)/gi)];
      const hasAnyRlsEnable = /ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(file.content);

      if (createTableMatches.length > 0 && !hasAnyRlsEnable) {
        const match = findMatch(file.lines, [/CREATE\s+TABLE\b/i]);
        findings.push({
          ruleId: 'PG-DB-001',
          category: 'secrets-db',
          severity: 'high',
          title: 'SQL table created without ENABLE ROW LEVEL SECURITY',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'In Supabase, tables in the exposed public schema without RLS enabled can be read or modified via the public anon key.',
          fix: 'Add ALTER TABLE <table_name> ENABLE ROW LEVEL SECURITY; and explicit least-privilege policies.',
        });
      }

      const policyBlocks = file.content.split(/;/);
      for (const block of policyBlocks) {
        if (
          /CREATE\s+POLICY/i.test(block) &&
          /\bFOR\s+(ALL|INSERT|UPDATE|DELETE)\b/i.test(block) &&
          /\b(USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(block)
        ) {
          const match = findMatch(file.lines, [/CREATE\s+POLICY/i]);
          findings.push({
            ruleId: 'PG-DB-001',
            category: 'secrets-db',
            severity: 'critical',
            title: 'Overly permissive SQL RLS write/all policy (true)',
            file: file.relativePath,
            line: match.line,
            snippet: match.snippet,
            why: 'A policy using (true) on ALL/INSERT/UPDATE/DELETE grants unrestricted write access to any authenticated or anonymous client.',
            fix: 'Scope the policy to the row owner (e.g., USING (auth.uid() = user_id)) or restrict it to service_role.',
          });
          break;
        }
      }

      return findings;
    },
  },
  {
    id: 'PG-DB-002',
    category: 'secrets-db',
    severity: 'critical',
    title: 'Firebase rules allow unrestricted public read/write access',
    description: 'Firestore or Storage rules contain `if true` allow clauses.',
    appliesTo: (file: FileEntry) => {
      const lower = file.relativePath.toLowerCase();
      return lower.endsWith('firestore.rules') || lower.endsWith('storage.rules');
    },
    scan: (file: FileEntry): Finding[] => {
      const openRule = /allow\s+(?:read\s*,\s*write|write)\s*:\s*if\s+true\b/;
      if (!openRule.test(file.content)) {
        return [];
      }
      const match = findMatch(file.lines, [openRule]);
      return [
        {
          ruleId: 'PG-DB-002',
          category: 'secrets-db',
          severity: 'critical',
          title: 'Firebase rules allow unauthenticated public writes',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Anyone on the internet can overwrite or wipe your entire Firestore database or Storage bucket.',
          fix: 'Require request.auth != null and verify resource ownership (request.auth.uid == resource.data.userId).',
        },
      ];
    },
  },
];
