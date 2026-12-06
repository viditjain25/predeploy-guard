import type { FileEntry, Finding, Rule } from '../types.js';
import { isCodeFile, isTestOrFixtureFile } from './helpers.js';

const TLS_DISABLE_PATTERNS: readonly RegExp[] = [
  /process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]/,
  /^\s*(?:export\s+)?NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0['"]?(?:\s|$)/,
  /\brequests\.[a-z_]+\([^)]*\bverify\s*=\s*False\b/,
  /\bverify\s*=\s*False\b\s*[,)]/,
];

const WILDCARD_ORIGIN_CODE =
  /(?:setHeader|header|headers)\s*\(\s*['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]|['"]Access-Control-Allow-Origin['"]\s*:\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]/;
const ALLOW_CREDENTIALS_CODE =
  /(?:setHeader|header|headers)\s*\(\s*['"]Access-Control-Allow-Credentials['"]\s*,\s*['"]true['"]|['"]Access-Control-Allow-Credentials['"]\s*:\s*['"]true['"]|\bcredentials\s*:\s*true\b/;

function isCommentOrDocLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    /^(?:title|description|why|fix)\s*:/.test(trimmed)
  );
}

function findCodeMatch(
  lines: readonly string[],
  patterns: readonly RegExp[],
): { line: number; snippet: string } | null {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (isCommentOrDocLine(line)) {
      continue;
    }
    if (patterns.some((p) => p.test(line))) {
      const trimmed = line.trim();
      return {
        line: i + 1,
        snippet: trimmed.length > 140 ? `${trimmed.slice(0, 137)}...` : trimmed,
      };
    }
  }
  return null;
}

export const headersCorsRules: Rule[] = [
  {
    id: 'PG-NET-001',
    category: 'headers-cors',
    severity: 'high',
    title: 'TLS certificate verification disabled in runtime code',
    description:
      'Disabling TLS certificate validation exposes outbound requests and credentials to MITM interception.',
    appliesTo: (file: FileEntry) => isCodeFile(file) && !isTestOrFixtureFile(file),
    scan: (file: FileEntry): Finding[] => {
      const match = findCodeMatch(file.lines, TLS_DISABLE_PATTERNS);
      if (!match) {
        return [];
      }
      return [
        {
          ruleId: 'PG-NET-001',
          category: 'headers-cors',
          severity: 'high',
          title: 'TLS certificate verification disabled in runtime code',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Setting NODE_TLS_REJECT_UNAUTHORIZED to 0 or verify=False disables SSL/TLS verification globally or per request.',
          fix: 'Remove the TLS bypass and configure proper CA certificates instead.',
        },
      ];
    },
  },
  {
    id: 'PG-NET-002',
    category: 'headers-cors',
    severity: 'high',
    title: 'Wildcard CORS origin combined with credentials enabled',
    description:
      'Allowing wildcard origin alongside credentialed requests weakens cross-origin isolation and breaks CORS spec safety.',
    appliesTo: (file: FileEntry) => isCodeFile(file) && !isTestOrFixtureFile(file),
    scan: (file: FileEntry): Finding[] => {
      const originMatch = findCodeMatch(file.lines, [WILDCARD_ORIGIN_CODE]);
      const credMatch = findCodeMatch(file.lines, [ALLOW_CREDENTIALS_CODE]);
      if (!originMatch || !credMatch) {
        return [];
      }
      return [
        {
          ruleId: 'PG-NET-002',
          category: 'headers-cors',
          severity: 'high',
          title: 'Wildcard CORS origin combined with credentials enabled',
          file: file.relativePath,
          line: originMatch.line,
          snippet: originMatch.snippet,
          why: 'Wildcard CORS with credentials misconfigures cross-origin access policies and is frequently an artifact of overly broad CORS workarounds.',
          fix: 'Replace wildcard origin with an explicit allowlist of trusted origins.',
        },
      ];
    },
  },
];
