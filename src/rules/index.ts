import type { Rule } from '../types.js';
import { aiSpendRules } from './ai-spend.js';
import { authRules } from './auth.js';
import { headersCorsRules } from './headers-cors.js';
import { paymentRules } from './payments.js';
import { secretsAndDbRules } from './secrets-db.js';

export const ALL_RULES: readonly Rule[] = [
  ...aiSpendRules,
  ...paymentRules,
  ...authRules,
  ...secretsAndDbRules,
  ...headersCorsRules,
];
