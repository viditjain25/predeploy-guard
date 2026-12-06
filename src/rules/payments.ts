import type { FileEntry, Finding, Rule } from '../types.js';
import {
  findMatch,
  hasAnyPattern,
  isServerEndpointFile,
  isWebhookFile,
} from './helpers.js';

const PAYMENT_WEBHOOK_SIGNALS: readonly RegExp[] = [
  /checkout\.session/,
  /payment_intent/,
  /invoice\.paid/,
  /payment\.captured/,
  /subscription\./,
  /\bstripe\b/i,
  /\brazorpay\b/i,
  /\blemonsqueezy\b/i,
  /\bpaddle\b/i,
];

const BODY_PARSE_PATTERNS: readonly RegExp[] = [
  /req\.json\s*\(/,
  /request\.json\s*\(/,
  /\breq\.body\b/,
  /await\s+request\.text\s*\(/,
];

const SIGNATURE_VERIFY_PATTERNS: readonly RegExp[] = [
  /webhooks\.constructEvent/,
  /validateWebhookSignature/,
  /verifyWebhook/,
  /createHmac\s*\(/,
  /timingSafeEqual\s*\(/,
  /stripe-signature/i,
  /x-razorpay-signature/i,
  /x-signature/i,
  /svix-signature/i,
  /Webhook\s*\(/,
];

const CHECKOUT_CREATE_PATTERNS: readonly RegExp[] = [
  /checkout\.sessions\.create\s*\(/,
  /paymentIntents\.create\s*\(/,
  /razorpay\.orders\.create\s*\(/,
];

const CLIENT_AMOUNT_PATTERNS: readonly RegExp[] = [
  /\b(?:amount|unit_amount|price|total)\s*:\s*(?:body|req\.body|data|payload|input|params)\./,
  /const\s*\{[^}]*\b(?:amount|unit_amount|price|total)\b[^}]*\}\s*=\s*(?:await\s+)?(?:req|request)\.json\s*\(/,
  /const\s*\{[^}]*\b(?:amount|unit_amount|price|total)\b[^}]*\}\s*=\s*req\.body\b/,
];

export const paymentRules: Rule[] = [
  {
    id: 'PG-PAY-001',
    category: 'payments',
    severity: 'critical',
    title: 'Payment webhook handler lacks signature verification',
    description:
      'Webhook endpoint processes payment events without verifying provider cryptographic signatures.',
    appliesTo: (file: FileEntry) => isServerEndpointFile(file) && isWebhookFile(file),
    scan: (file: FileEntry): Finding[] => {
      if (
        !hasAnyPattern(file.content, PAYMENT_WEBHOOK_SIGNALS) ||
        !hasAnyPattern(file.content, BODY_PARSE_PATTERNS)
      ) {
        return [];
      }
      if (hasAnyPattern(file.content, SIGNATURE_VERIFY_PATTERNS)) {
        return [];
      }
      const match = findMatch(file.lines, BODY_PARSE_PATTERNS);
      return [
        {
          ruleId: 'PG-PAY-001',
          category: 'payments',
          severity: 'critical',
          title: 'Payment webhook handler lacks signature verification',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'Attackers can POST forged checkout.session.completed or payment.captured JSON directly to grant themselves paid plans for free.',
          fix: 'Verify the raw request body against the provider signature header (e.g., stripe.webhooks.constructEvent or HMAC timingSafeEqual) before trusting the event.',
        },
      ];
    },
  },
  {
    id: 'PG-PAY-002',
    category: 'payments',
    severity: 'critical',
    title: 'Checkout/payment amount appears derived from client request body',
    description:
      'Payment creation reads amount/price directly from request input instead of looking up authoritative pricing on the server.',
    appliesTo: (file: FileEntry) => isServerEndpointFile(file),
    scan: (file: FileEntry): Finding[] => {
      if (!hasAnyPattern(file.content, CHECKOUT_CREATE_PATTERNS)) {
        return [];
      }
      if (!hasAnyPattern(file.content, CLIENT_AMOUNT_PATTERNS)) {
        return [];
      }
      const match = findMatch(file.lines, CLIENT_AMOUNT_PATTERNS);
      return [
        {
          ruleId: 'PG-PAY-002',
          category: 'payments',
          severity: 'critical',
          title: 'Checkout/payment amount appears derived from client request body',
          file: file.relativePath,
          line: match.line,
          snippet: match.snippet,
          why: 'A user can modify the client payload to pay 1 cent or 0 instead of the real product price.',
          fix: 'Pass only a plan/product ID from the client and look up the canonical amount/price ID on the server.',
        },
      ];
    },
  },
];
