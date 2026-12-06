import path from 'node:path';
import { ALL_RULES } from './rules/index.js';
import type { Finding, ScanOptions, ScanResult, Severity } from './types.js';
import { collectFiles } from './walker.js';

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function severityRank(severity: Severity): number {
  return SEVERITY_ORDER[severity];
}

/**
 * Scans a project directory deterministically for pre-deploy security, auth,
 * payment webhook, and AI-spend exposure issues.
 */
export function scanDirectory(options: ScanOptions): ScanResult {
  const start = Date.now();
  const resolvedDir = path.resolve(options.targetDir);
  const files = collectFiles(resolvedDir);
  const ignoreRules = options.ignoreRules ?? new Set<string>();

  const findings: Finding[] = [];

  for (const rule of ALL_RULES) {
    if (ignoreRules.has(rule.id)) {
      continue;
    }
    for (const file of files) {
      if (!rule.appliesTo(file)) {
        continue;
      }
      const ruleFindings = rule.scan(file, files);
      findings.push(...ruleFindings);
    }
  }

  findings.sort((a, b) => {
    const sevDiff = severityRank(a.severity) - severityRank(b.severity);
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    return a.line - b.line;
  });

  const summary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return {
    targetDir: resolvedDir,
    filesScanned: files.length,
    durationMs: Date.now() - start,
    summary,
    findings,
  };
}
