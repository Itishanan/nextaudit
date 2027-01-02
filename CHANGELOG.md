# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Monorepo support** — a workspace root (npm/yarn/pnpm workspaces) is scanned app by app: every workspace
  package with a `next` dependency or `next.config.*` becomes its own project, findings get root-relative paths and an
  `app` field, and the pretty / JSON (`apps[]`) / markdown reports summarise each app. `next` versions are resolved per
  app from the root lockfile (pnpm importers, nested npm installs) and only accepted if they fit the app's declared
  range. Nested apps are not scanned twice, and a warning is printed when an app has its own config file.
- **NA014 next-connect support** — `next-connect` routers (`nc()` / `createRouter()` chains, `const router = …`
  bindings and later `router.post(…)` statements) are analysed like `req.method` branches. `.use(auth)` only covers
  handlers registered after it, per-route guards (`.post(requireAuth, handler)`) and a 401/403 before the write
  count, and a file is skipped when routes are registered conditionally or in helpers.
- **NA014 api-method-auth-gap** — Pages Router API routes that dispatch on `req.method` (`switch`, `if`,
  `['PUT', 'PATCH'].includes(req.method)`) and authenticate some methods but have a POST / PUT / PATCH / DELETE
  branch that writes data without a session check. Auth before the dispatch, auth wrappers and local auth helpers
  count as covering every method. Config key `NA014` / `api-method-auth-gap`.
- **NA013 ssr-props-no-auth** — Pages Router `getServerSideProps` that reads from a data layer on an admin /
  account / billing-style route without a session check, or that returns password hashes, API keys or tokens in
  `props`. Recognises configured and imported auth helpers, `withPageAuthRequired` and iron-session wrappers, and
  `req.session`. Config key `NA013` / `ssr-props-no-auth`.

## [0.3.0] - 2026-12-29

### Added

- **`--fix`** prints ready-to-paste patches under findings: NA004 lists the missing header entries (or a
  complete `headers()` method / `next.config.mjs`), NA002 shows the `NEXT_PUBLIC_` rename (flagging name collisions with existing env
  variables) without printing values. Files are never modified. Available in pretty, JSON (`suggestion`) and
  markdown output. NA005 shows the unescaped `JSON.stringify(...)` call with `.replace(/</g, '\\u003c')` appended.
- **`--changed-since <git-ref>`** reports and gates on findings in files changed since the ref's merge-base
  with `HEAD` (plus uncommitted and untracked files). The full project is still scanned for context.
- **`--format markdown`** prints a PR-comment-ready report (severity breakdown, findings table capped at 50
  rows, collapsible fixes; scanned text is escaped). `--format` also accepts `pretty|json|sarif`; `--json` and
  `--sarif` remain as aliases.
- **`--baseline <file>`** reports only findings that are not in the baseline, so `--fail-on` gates new
  problems only. Fingerprints are matched as a multiset; stale entries are reported; `--json` gains
  `summary.baselined`. A missing/invalid baseline exits 2.
- **`--baseline-write`** records current findings in `nextaudit-baseline.json` with line-shift-stable
  fingerprints (rule + file + normalised source line + message, plus an occurrence index for
  duplicates). Output is deterministic. `--baseline-file <file>` picks another path. Exits 0.
- **Composite GitHub Action** (`action.yml`) — `uses: Itishanan/nextaudit@<ref>` scans the checked-out
  repo, uploads SARIF to code scanning and writes a severity-sorted findings table to the job
  summary. Inputs: `path`, `fail-on`, `config`, `upload-sarif`; outputs: `findings`, `sarif-file`.
  Inputs are passed through environment variables, never interpolated into shell. The SARIF upload
  runs even when the `fail-on` gate fails the job.

## [0.2.0] - 2026-12-21

### Added

- **Docs/fixture coverage test** — CI now fails if a rule lacks a docs page, a README table row, a
  changelog entry, or a hit in the `vulnerable-app` fixture (and if `clean-app` triggers anything).

- **JSON schema for `nextaudit.config.json`** — `schema/nextaudit.config.schema.json`, shipped in the
  package and importable as `nextaudit/config.schema.json`. Gives editors autocompletion and validation
  for `rules` (ids and names), `failOn` and the list options; a test keeps it in sync with the runtime.

- **NA007 open-redirect** — `redirect()` / `permanentRedirect()` called with values derived from
  `searchParams`, route `params`, form data or request data (local taint through `const` bindings and
  destructuring). Destinations pinned by a fixed `/path` or `https://host/` prefix are not reported.

- **NA008 ssrf** — `fetch()`, `axios`, `got`, `ky`, `ofetch`, `undici` and friends called with a URL
  derived from the request body, query string, route `params`, `searchParams` or form data. Fixed-host
  prefixes, env-based base URLs, lookup tables and hostname allowlists are not reported. Taint is tracked
  through local variables, destructuring and template literals, per top-level function.

- **NA009 unsafe-remote-images** — `images.remotePatterns` entries with `hostname: '**'`, bare-TLD or
  shared-hosting suffix wildcards (`**.com`, `**.vercel.app`), and wildcard entries in `images.domains`
  in `next.config.*`. Local bindings, spreads, ternaries and `||` fallbacks are followed.

- **NA010 production-source-maps** — `productionBrowserSourceMaps: true` in `next.config.*`, including
  values bound to local constants, ternary / `||` branches and later `config.productionBrowserSourceMaps = true`
  assignments.

- **NA011 auth-route-rate-limit** — login / signup / password-reset / OTP route handlers, Pages API routes
  and server actions with no rate limiter (`@upstash/ratelimit`, Arcjet, `rate-limiter-flexible`, `*rateLimit*`
  helpers, wrappers; helpers are followed across files). A limiter in middleware covers every route. New
  `rateLimitFunctions` config option for custom helpers.

- **NA012 insecure-cookies** — session / token cookies set via `cookies().set()` (`next/headers`) or
  `response.cookies.set()` without `httpOnly`, `secure` or `sameSite`, or with them explicitly disabled.
  Local option objects, spreads and helper functions are followed; deletions, CSRF cookies and
  `request.cookies` are not reported.
- **NA012** also covers hand-built `Set-Cookie` headers (`Headers.set/append`, `res.setHeader`, `headers` objects,
  `cookie.serialize`) and `iron-session` `cookieOptions` that disable `httpOnly`, `secure` or `sameSite`.

### Changed

- **NA007** no longer reports redirects that are guarded by a relative-path check
  (`startsWith('/')` plus `//` and `/\` rejection, or an equivalent regex), an allowlist
  (`includes` / `has` / equality) or a same-origin check (`new URL(x, base).origin === …`), whether
  in an `if`, a ternary, `&&` or an early return.
- **NA007** recognises `ALLOWED.includes(url.hostname)` hostname allowlists and treats a fixed host followed
  directly by `?` or `#` (`https://example.com?next=${x}`) as pinned.

## [0.1.0] - 2026-12-09

First public release.

### Added

- `nextaudit [path]` CLI that statically scans Next.js projects (App Router and Pages Router) with
  pretty terminal output (default), `--json`, and `--sarif` (SARIF 2.1.0 for GitHub code scanning).
- `--fail-on <critical|high|medium|low|none>` (default `high`), `--output`, `--config`,
  `--list-rules`, `--no-color`.
- Rules:
  - **NA001 server-action-no-auth** — mutating server actions without an auth/session check;
    follows local and imported auth helpers.
  - **NA002 public-env-secret** — secrets exposed via `NEXT_PUBLIC_*` in `.env*` files and code,
    by name and by value shape (Stripe, Supabase service-role JWTs, GitHub, AWS, private keys,
    database URLs), without ever printing values.
  - **NA003 middleware-only-auth** — route handlers, API routes and server actions that rely only on
    `middleware.ts` / `proxy.ts` for auth (CVE-2025-29927 class).
  - **NA004 missing-security-headers** — CSP, X-Frame-Options / frame-ancestors, HSTS,
    X-Content-Type-Options, Referrer-Policy across `next.config.*`, middleware and `vercel.json`.
  - **NA005 dangerous-html** — `dangerouslySetInnerHTML` with unsanitized values and unescaped
    JSON-LD.
  - **NA006 vulnerable-next-version** — installed / locked / declared `next` version matched
    against reviewed GitHub Security Advisories (data generated by
    `scripts/update-advisories.mjs`).
- `nextaudit.config.json`: disable rules or override severity, ignore globs, custom auth functions,
  sanitizers, public env allowlist, public actions, `failOn`.
- Inline suppressions: `// nextaudit-ignore NA001`, `// nextaudit-ignore-file NA004`.
- Programmatic API (`import { audit } from 'nextaudit'`).

[Unreleased]: https://github.com/Itishanan/nextaudit/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Itishanan/nextaudit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Itishanan/nextaudit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Itishanan/nextaudit/releases/tag/v0.1.0
