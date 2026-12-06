import fs from 'node:fs';
import path from 'node:path';
import type { FileEntry } from './types.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.vercel',
  '.output',
  'dist',
  'build',
  'out',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  '.dart_tool',
]);

const ALLOWED_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.sql',
  '.rules',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.env',
  '.dart',
]);

const MAX_FILE_BYTES = 512 * 1024;

function isScannableFile(fileName: string): boolean {
  if (fileName.startsWith('.env')) {
    return true;
  }
  const ext = path.extname(fileName).toLowerCase();
  if (ALLOWED_EXTS.has(ext)) {
    return true;
  }
  return fileName === 'firestore.rules' || fileName === 'storage.rules';
}

function parseGitignore(rootDir: string): string[] {
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) {
    return [];
  }
  return fs
    .readFileSync(gitignorePath, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#') && !line.startsWith('!'))
    .map((line) => line.replace(/^\//, '').replace(/\/$/, ''));
}

function matchesIgnoredSegment(relativePath: string, patterns: readonly string[]): boolean {
  const segments = relativePath.split('/');
  for (const pattern of patterns) {
    if (!pattern.includes('*') && (segments.includes(pattern) || relativePath === pattern)) {
      return true;
    }
  }
  return false;
}

/**
 * Recursively collects scannable text source/config files under `targetDir`.
 */
export function collectFiles(targetDir: string): FileEntry[] {
  const resolvedRoot = path.resolve(targetDir);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Target directory does not exist: ${resolvedRoot}`);
  }

  const gitignorePatterns = parseGitignore(resolvedRoot);
  const results: FileEntry[] = [];

  function walk(currentDir: string): void {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const absPath = path.join(currentDir, entry.name);
      const relPath = path.relative(resolvedRoot, absPath).split(path.sep).join('/');

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || matchesIgnoredSegment(relPath, gitignorePatterns)) {
          continue;
        }
        walk(absPath);
        continue;
      }

      if (!entry.isFile() || !isScannableFile(entry.name)) {
        continue;
      }

      // Skip .env files only if explicitly gitignored? No: local .env leaks/secrets matter,
      // while build/vendor dirs are skipped above. Skip lockfiles that add megabytes of noise.
      if (
        entry.name === 'package-lock.json' ||
        entry.name === 'pnpm-lock.yaml' ||
        entry.name === 'yarn.lock'
      ) {
        continue;
      }

      const stat = fs.statSync(absPath);
      if (stat.size > MAX_FILE_BYTES) {
        continue;
      }

      const content = fs.readFileSync(absPath, 'utf8');
      if (content.includes('\u0000')) {
        continue;
      }

      results.push({
        relativePath: relPath,
        absolutePath: absPath,
        content,
        lines: content.split(/\r?\n/),
      });
    }
  }

  walk(resolvedRoot);
  return results;
}
