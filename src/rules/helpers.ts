import type { FileEntry } from '../types.js';

const CODE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'];

export function isCodeFile(file: FileEntry): boolean {
  return CODE_EXTS.some((ext) => file.relativePath.toLowerCase().endsWith(ext));
}

export function isTestOrFixtureFile(file: FileEntry): boolean {
  const lower = file.relativePath.toLowerCase();
  return (
    lower.includes('.test.') ||
    lower.includes('.spec.') ||
    lower.includes('__tests__/') ||
    lower.includes('/tests/') ||
    lower.startsWith('tests/') ||
    lower.includes('/fixtures/') ||
    lower.startsWith('fixtures/') ||
    lower.includes('/mocks/')
  );
}

export function isServerEndpointFile(file: FileEntry): boolean {
  const lower = file.relativePath.toLowerCase();
  if (!isCodeFile(file) || isTestOrFixtureFile(file)) {
    return false;
  }
  if (
    /\/api\/.*route\.(ts|js|mjs|cjs)$/.test(lower) ||
    /(^|\/)pages\/api\/.*\.(ts|js|mjs)$/.test(lower) ||
    /(^|\/)(routes?|controllers?|endpoints?|api)\/.*\.(ts|js|py)$/.test(lower)
  ) {
    return true;
  }
  return (
    /@(app|router)\.(post|put|patch|delete|get)\s*\(/i.test(file.content) ||
    /\b(app|router)\.(post|put|patch|delete)\s*\(/i.test(file.content)
  );
}

export function isWebhookFile(file: FileEntry): boolean {
  const lower = file.relativePath.toLowerCase();
  return lower.includes('webhook') || /\/webhooks?\b/i.test(file.content);
}

export function isClientContextFile(file: FileEntry): boolean {
  const lower = file.relativePath.toLowerCase();
  if (
    lower.includes('/components/') ||
    lower.startsWith('components/') ||
    lower.endsWith('.dart')
  ) {
    return true;
  }
  const head = file.lines.slice(0, 6).join('\n');
  return /['"]use client['"]/.test(head);
}

export function hasAnyPattern(text: string, patterns: readonly RegExp[]): boolean {
  return patterns.some((pattern) => pattern.test(text));
}

export function findMatch(
  lines: readonly string[],
  patterns: readonly RegExp[],
  maskSecrets = false,
): { line: number; snippet: string } {
  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx] ?? '';
    for (const pattern of patterns) {
      if (pattern.test(rawLine)) {
        const trimmed = rawLine.trim();
        const snippet = maskSecrets ? redactLiteralSecrets(trimmed) : trimmed;
        return {
          line: idx + 1,
          snippet: snippet.length > 140 ? `${snippet.slice(0, 137)}...` : snippet,
        };
      }
    }
  }
  return { line: 1, snippet: (lines[0] ?? '').trim().slice(0, 140) };
}

export function redactLiteralSecrets(text: string): string {
  return text.replace(
    /((?:sk-proj-|sk-ant-api|sk_live_|rk_live_|ghp_|github_pat_|AIzaSy|AKIA)[A-Za-z0-9_-]{4})[A-Za-z0-9_-]{8,}/g,
    '$1***REDACTED***',
  );
}

export const AUTH_CHECK_PATTERNS: readonly RegExp[] = [
  /\.auth\.getUser\s*\(/,
  /\bgetServerSession\s*\(/,
  /\bcurrentUser\s*\(/,
  /\bverifyIdToken\s*\(/,
  /\brequireAuth\b/,
  /\bauthenticate\b/i,
  /\bgetAuth\s*\(/,
  /\bauth\s*\(\s*\)/,
  /\bDepends\s*\(\s*get_current_user/,
  /headers\.get\s*\(\s*['"](authorization|x-api-key)['"]\s*\)/i,
  /req\.headers\[['"](authorization|x-api-key)['"]\]/i,
  /process\.env\.CRON_SECRET/,
];

export const RATE_LIMIT_PATTERNS: readonly RegExp[] = [
  /\bratelimit\b/i,
  /\brate_limit/i,
  /\blimiter\b/i,
  /@upstash\/ratelimit/,
  /\bslowapi\b/i,
  /\bcheckQuota\b/i,
  /\bconsumeCredits\b/i,
];
