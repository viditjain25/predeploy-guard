#!/usr/bin/env node
import { formatResult } from './formatters/index.js';
import { scanDirectory, severityRank } from './scanner.js';
import type { CliOptions, OutputFormat, Severity } from './types.js';

const VERSION = '0.1.0';

const HELP_TEXT = `predeploy-guard v${VERSION}
Deterministic local pre-deploy auditor for auth, payment webhooks, DB rules, secrets, and AI-spend leaks.

Usage:
  predeploy-guard [targetDir] [options]

Options:
  --format <text|json|sarif>   Output format (default: text)
  --fail-on <level>            Exit non-zero at or above severity:
                               critical | high | medium | low | none (default: high)
  --ignore-rule <ruleId>       Skip a rule ID (repeatable or comma-separated)
  -h, --help                   Show this help text
  -v, --version                Show version number
`;

const VALID_FORMATS = new Set<OutputFormat>(['text', 'json', 'sarif']);
const VALID_FAIL_LEVELS = new Set<Severity | 'none'>([
  'critical',
  'high',
  'medium',
  'low',
  'none',
]);

export function parseArgs(argv: readonly string[]): CliOptions {
  let targetDir = '.';
  let format: OutputFormat = 'text';
  let failOn: Severity | 'none' = 'high';
  let showHelp = false;
  let showVersion = false;
  const ignoreRules = new Set<string>();

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) {
      continue;
    }

    if (arg === '-h' || arg === '--help') {
      showHelp = true;
    } else if (arg === '-v' || arg === '--version') {
      showVersion = true;
    } else if (arg === '--format') {
      const value = argv[++i] as OutputFormat | undefined;
      if (!value || !VALID_FORMATS.has(value)) {
        throw new Error(`Invalid --format value: ${value ?? '(missing)'}`);
      }
      format = value;
    } else if (arg === '--fail-on') {
      const value = argv[++i] as (Severity | 'none') | undefined;
      if (!value || !VALID_FAIL_LEVELS.has(value)) {
        throw new Error(`Invalid --fail-on value: ${value ?? '(missing)'}`);
      }
      failOn = value;
    } else if (arg === '--ignore-rule') {
      const value = argv[++i];
      if (!value) {
        throw new Error('Missing rule ID after --ignore-rule');
      }
      for (const id of value.split(',')) {
        const trimmed = id.trim();
        if (trimmed) {
          ignoreRules.add(trimmed);
        }
      }
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      targetDir = arg;
    }
  }

  return { targetDir, format, failOn, ignoreRules, showHelp, showVersion };
}

export function shouldFail(
  failOn: Severity | 'none',
  findings: readonly { severity: Severity }[],
): boolean {
  if (failOn === 'none') {
    return false;
  }
  const threshold = severityRank(failOn);
  return findings.some((finding) => severityRank(finding.severity) <= threshold);
}

function main(): void {
  try {
    const options = parseArgs(process.argv.slice(2));
    if (options.showHelp) {
      console.log(HELP_TEXT);
      return;
    }
    if (options.showVersion) {
      console.log(VERSION);
      return;
    }

    const result = scanDirectory({
      targetDir: options.targetDir,
      ignoreRules: options.ignoreRules,
    });
    console.log(formatResult(result, options.format));

    if (shouldFail(options.failOn, result.findings)) {
      process.exitCode = 1;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`predeploy-guard error: ${message}`);
    process.exitCode = 2;
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('cli.js') || process.argv[1].endsWith('cli.ts'));

if (isEntrypoint) {
  main();
}
