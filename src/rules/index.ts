export { secretRules } from './secrets.js';
export { securityRules, styleRules, fileAndStyleRules } from './antipatterns.js';
export type { Rule, RuleHit } from './types.js';

import { fileAndStyleRules } from './antipatterns.js';
import { dependencyRules } from './deps.js';
import { secretRules } from './secrets.js';
import type { Rule } from './types.js';

export const allRules: Rule[] = [...secretRules, ...fileAndStyleRules, ...dependencyRules];

export const rulesById: Map<string, Rule> = new Map(allRules.map((rule) => [rule.id, rule]));
