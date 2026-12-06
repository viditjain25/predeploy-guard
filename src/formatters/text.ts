import type { ScanResult, Severity } from '../types.js';

const BADGE: Record<Severity, string> = {
  critical: '[CRITICAL]',
  high: '[HIGH]',
  medium: '[MEDIUM]',
  low: '[LOW]',
};

export function formatText(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(
    `predeploy-guard scanned ${result.filesScanned} file(s) in ${result.durationMs}ms`,
  );

  if (result.findings.length === 0) {
    lines.push('PASS: 0 security, payment, auth, or AI-spend leak issues detected.');
    return lines.join('\n');
  }

  lines.push(
    `Found ${result.summary.total} issue(s): ${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium, ${result.summary.low} low`,
  );
  lines.push('');

  for (const f of result.findings) {
    lines.push(`${BADGE[f.severity]} ${f.ruleId} — ${f.title}`);
    lines.push(`  Location : ${f.file}:${f.line}`);
    lines.push(`  Code     : ${f.snippet}`);
    lines.push(`  Why      : ${f.why}`);
    lines.push(`  Fix      : ${f.fix}`);
    lines.push('');
  }

  return lines.join('\n').trimEnd();
}
