export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type RuleCategory =
  | 'ai-spend'
  | 'payments'
  | 'auth'
  | 'secrets-db'
  | 'headers-cors';

export type OutputFormat = 'text' | 'json' | 'sarif';

export interface Finding {
  ruleId: string;
  category: RuleCategory;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  snippet: string;
  why: string;
  fix: string;
}

export interface FileEntry {
  /** Path relative to scanned root, normalized with forward slashes. */
  relativePath: string;
  /** Absolute path on disk. */
  absolutePath: string;
  /** File contents as UTF-8 text. */
  content: string;
  /** Pre-split lines for accurate 1-based line reporting. */
  lines: string[];
}

export interface Rule {
  id: string;
  category: RuleCategory;
  severity: Severity;
  title: string;
  description: string;
  appliesTo: (file: FileEntry) => boolean;
  scan: (file: FileEntry, allFiles: readonly FileEntry[]) => Finding[];
}

export interface ScanSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ScanResult {
  targetDir: string;
  filesScanned: number;
  durationMs: number;
  summary: ScanSummary;
  findings: Finding[];
}

export interface ScanOptions {
  targetDir: string;
  ignoreRules?: ReadonlySet<string> | undefined;
}

export interface CliOptions extends ScanOptions {
  format: OutputFormat;
  failOn: Severity | 'none';
  showHelp: boolean;
  showVersion: boolean;
}
