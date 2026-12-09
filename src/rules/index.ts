import type { Rule } from '../types.js';
import { serverActionNoAuth } from './na001-server-action-no-auth.js';

/** All built-in rules, in id order. */
export const rules: Rule[] = [serverActionNoAuth];
