import { ALL_RULES } from '../rules/index.js';
import type { ScanResult, Severity } from '../types.js';

const SARIF_LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
};

/**
 * Formats scan output as SARIF 2.1.0 for GitHub Code Scanning and CI pipelines.
 */
export function formatSarif(result: ScanResult): string {
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'predeploy-guard',
            version: '0.1.0',
            informationUri: 'https://github.com/viditjain25/predeploy-guard',
            rules: ALL_RULES.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              defaultConfiguration: {
                level: SARIF_LEVEL[rule.severity],
              },
              properties: {
                category: rule.category,
                severity: rule.severity,
              },
            })),
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: SARIF_LEVEL[finding.severity],
          message: {
            text: `${finding.title}. ${finding.why} Fix: ${finding.fix}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: finding.file,
                  uriBaseId: '%SRCROOT%',
                },
                region: {
                  startLine: finding.line,
                  snippet: { text: finding.snippet },
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
