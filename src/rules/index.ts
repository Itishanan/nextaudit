import type { Rule } from '../types.js';
import { serverActionNoAuth } from './na001-server-action-no-auth.js';
import { publicEnvSecret } from './na002-public-env-secret.js';
import { middlewareOnlyAuth } from './na003-middleware-only-auth.js';
import { missingSecurityHeaders } from './na004-missing-security-headers.js';
import { dangerousHtml } from './na005-dangerous-html.js';
import { vulnerableNextVersion } from './na006-vulnerable-next-version.js';
import { openRedirect } from './na007-open-redirect.js';
import { ssrf } from './na008-ssrf.js';
import { unsafeRemoteImages } from './na009-unsafe-remote-images.js';
import { productionSourceMaps } from './na010-production-source-maps.js';
import { authRouteRateLimit } from './na011-auth-route-rate-limit.js';
import { insecureCookies } from './na012-insecure-cookies.js';
import { ssrPropsNoAuth } from './na013-ssr-props-no-auth.js';
import { apiMethodAuthGap } from './na014-api-method-auth-gap.js';

/** All built-in rules, in id order. */
export const rules: Rule[] = [
  serverActionNoAuth,
  publicEnvSecret,
  middlewareOnlyAuth,
  missingSecurityHeaders,
  dangerousHtml,
  vulnerableNextVersion,
  openRedirect,
  ssrf,
  unsafeRemoteImages,
  productionSourceMaps,
  authRouteRateLimit,
  insecureCookies,
  ssrPropsNoAuth,
  apiMethodAuthGap,
];
