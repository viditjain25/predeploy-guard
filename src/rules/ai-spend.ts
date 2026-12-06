import type { FileEntry, Finding, Rule } from '../types.js';
import {
  AUTH_CHECK_PATTERNS,
  RATE_LIMIT_PATTERNS,
  findMatch,
  hasAnyPattern,
  isServerEndpointFile,
  isWebhookFile,
} from './helpers.js';

const LLM_CALL_PATTERNS: readonly RegExp[] = [
  /\bopenai\.[a-zA-Z.]*\.(create|generate)/,
  /\bnew\s+OpenAI\s*\(/,
  /\banthropic\.messages\.create/,
  /\bnew\s+Anthropic\s*\(/,
  /\b(streamText|generateText|generateObject)\s*\(/,
  /\bGenerativeModel\b|\bgetGenerativeModel\s*\(/,
  /api\.openai\.com\/v1\//,
  /api\.anthropic\.com\/v1\//,
  /generativelanguage\.googleapis\.com/,
];

const TOKEN_CAP_PATTERNS: readonly RegExp[] = [
  /\bmax_tokens\b/,
  /\bmaxTokens\b/,
  /\bmaxOutputTokens\b/,
  /\bmax_output_tokens\b/,
  /\bmax_completion_tokens\b/,
];

export const aiSpendRules: Rule[] = [
  {
    id: 'PG-AI-001',
    category: 'ai-spend',
    severity: 'critical',
    title: 'Public AI/LLM endpoint without auth or rate limiting',
    description:
      'API handler invokes a paid LLM provider with no visible authentication check or rate limit, risking runaway API bills.',
    appliesTo: (file: FileEntry) => isServerEndpointFile(file) && !isWebhookFile(file),
    scan: (file: FileEntry): Finding[] => {
      if (!hasAnyPattern(file.content, LLM_CALL_PATTERNS)) {
        return [];
      }
      const hasAuth = hasAnyPattern(file.content, AUTH_CHECK_PATTERNS);
      const hasRateLimit = hasAnyPattern(file.content, RATE_LIMIT_PATTERNS);

      if (hasAuth || hasRateLimit) {
        return [];
      }

      const match = findMatch(file.lines, LLM_CALL_PATTERNS);
      return [
        {
          ruleId: 'PG-AI-001',
          category: 'ai-spend',
          severity: 'critical',
          title: 'Public AI/LLM endpoint without auth or rate limiting',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Anyone on the internet can curl this endpoint in a loop and drain your OpenAI/Anthropic/Gemini billing quota.',
          fix: 'Require verified user auth (e.g. getUser() / auth()) AND apply per-user/IP rate limiting (e.g. Upstash Ratelimit) before invoking the LLM.',
        },
      ];
    },
  },
  {
    id: 'PG-AI-002',
    category: 'ai-spend',
    severity: 'medium',
    title: 'LLM call missing explicit max output token cap',
    description:
      'LLM invocation omits max_tokens / maxOutputTokens, allowing unconstrained generation length and unpredictable token spend.',
    appliesTo: (file: FileEntry) => isServerEndpointFile(file),
    scan: (file: FileEntry): Finding[] => {
      if (!hasAnyPattern(file.content, LLM_CALL_PATTERNS)) {
        return [];
      }
      if (hasAnyPattern(file.content, TOKEN_CAP_PATTERNS)) {
        return [];
      }
      const match = findMatch(file.lines, LLM_CALL_PATTERNS);
      return [
        {
          ruleId: 'PG-AI-002',
          category: 'ai-spend',
          severity: 'medium',
          title: 'LLM call missing explicit max output token cap',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Unbounded completions let adversarial or long prompts generate maximum-context outputs on every call.',
          fix: 'Set an explicit output cap such as max_tokens, maxOutputTokens, or maxTokens.',
        },
      ];
    },
  },
];
