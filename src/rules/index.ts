import type { Rule } from '../types.js';
import { serverActionNoAuth } from './na001-server-action-no-auth.js';
import { publicEnvSecret } from './na002-public-env-secret.js';
import { middlewareOnlyAuth } from './na003-middleware-only-auth.js';
import { missingSecurityHeaders } from './na004-missing-security-headers.js';

/** All built-in rules, in id order. */
export const rules: Rule[] = [
  serverActionNoAuth,
  publicEnvSecret,
  middlewareOnlyAuth,
  missingSecurityHeaders,
];
