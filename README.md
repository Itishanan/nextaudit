# nextaudit

**Static security audit for Next.js apps.** Finds unauthenticated server actions, secrets leaked
through `NEXT_PUBLIC_*`, auth that lives only in middleware, missing security headers, unsanitized
`dangerouslySetInnerHTML` and vulnerable Next.js versions — in seconds, without running your app.

[![CI](https://github.com/Itishanan/nextaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Itishanan/nextaudit/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Itishanan/nextaudit/actions/workflows/codeql.yml/badge.svg)](https://github.com/Itishanan/nextaudit/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-339933.svg?logo=node.js&logoColor=white)](./package.json)

```bash
npx nextaudit            # scan the current directory
```

## Why

Next.js makes it easy to blur the line between server and client — and attackers live on that line.

- **Middleware is not an auth layer.** [CVE-2025-29927](https://github.com/advisories/GHSA-f82v-jwr5-mffw)
  (critical, March 2025) let anyone skip `middleware.ts` entirely by sending a single
  `x-middleware-subrequest` header. Every self-hosted app that only checked auth in middleware was
  open. Vercel's [postmortem](https://vercel.com/blog/postmortem-on-next-js-middleware-bypass):
  _"We do not recommend Middleware to be the sole method of protecting routes in your
  application."_ More middleware/proxy bypass advisories followed in 2026.
- **Server actions are public endpoints.** Every `'use server'` function gets an ID that ships to
  the browser and can be called with arbitrary arguments. The Next.js docs: _"Treat Server Actions
  with the same security considerations as public-facing API endpoints, and verify if the user is
  allowed to perform a mutation."_ Even the official Next.js Learn dashboard's invoice actions have
  no per-action auth check.
- **`NEXT_PUBLIC_` means public.** Those variables are inlined into the JavaScript bundle at build
  time. A `service_role` key or Stripe secret key with that prefix is readable by every visitor.
- **Next.js itself ships security fixes constantly.** The GitHub Advisory Database lists 84
  reviewed advisories for `next` as of 2026-12-09, including server-action SSRF
  ([CVE-2024-34351](https://github.com/advisories/GHSA-fr5h-rqp8-mj6g)) and RCE in the React
  Flight protocol ([GHSA-9qr9-h5gf-34mp](https://github.com/advisories/GHSA-9qr9-h5gf-34mp)).

General-purpose linters don't know any of this. nextaudit does — and explains how to fix each
finding.

## Install & usage

Requires Node.js 18 or newer.

```bash
npx nextaudit                       # scan ./
npx nextaudit apps/web              # scan another directory
npx nextaudit --fail-on medium      # stricter CI gate
npx nextaudit --json > report.json  # machine-readable
npx nextaudit --sarif -o nextaudit.sarif   # GitHub code scanning
```

> **Note:** the npm package is publish-ready but **not on the registry yet**, so `npx nextaudit`
> will work once v0.3.0 is published. Until then, run it from source (same flags):
>
> ```bash
> git clone --depth 1 --branch v0.3.0 https://github.com/Itishanan/nextaudit
> cd nextaudit && npm ci            # `prepare` builds dist/
> node dist/cli.js /path/to/your/next-app
> ```

| Option                  | Description                                                                                            |
| ----------------------- | ------------------------------------------------------------------------------------------------------ |
| `--format <name>`       | `pretty` (default), `json`, `sarif` or `markdown` (for PR comments)                                    |
| `--json`                | JSON report (`summary`, `findings[]`, `warnings[]`); same as `--format json`                           |
| `--sarif`               | SARIF 2.1.0 report for GitHub code scanning; same as `--format sarif`                                  |
| `-o, --output <file>`   | Write the report to a file instead of stdout                                                           |
| `--fail-on <severity>`  | `critical`, `high` (default), `medium`, `low` or `none`                                                |
| `--baseline <file>`     | Hide findings recorded in the baseline; report and gate on new ones only                               |
| `--changed-since <ref>` | Report only findings in files changed since a git ref (e.g. `origin/main`)                             |
| `--fix`                 | Print ready-to-paste patches (NA002 renames, NA004 headers, NA005 JSON-LD escaping); never edits files |
| `--baseline-write`      | Record current findings in `nextaudit-baseline.json` and exit 0                                        |
| `--baseline-file <f>`   | Baseline path (default: `nextaudit-baseline.json` in the scanned path)                                 |
| `-c, --config <file>`   | Config file (default: `./nextaudit.config.json` when present)                                          |
| `--no-color`            | Disable colors (`NO_COLOR` is honoured too)                                                            |
| `--list-rules`          | Print all rules                                                                                        |

**Markdown:** `nextaudit --format markdown -o nextaudit.md` writes a PR-comment-ready report (severity
breakdown, findings table capped at 50 rows, collapsible "How to fix"). Text from scanned code is escaped.

**Suggested patches:** `nextaudit --fix` adds a ready-to-paste patch under findings that have one: NA004
prints the missing header entries (or a full `headers()` / `next.config.mjs` when there is none), NA002 prints the
`NEXT_PUBLIC_` rename (and warns when the new name already exists in an env file; never prints values), NA005 shows the
`JSON.stringify(...)` call with `.replace(/</g, '\\u003c')` appended. It never edits your files. Works
with pretty, `--json` (`suggestion` field) and markdown output; not with SARIF or `--baseline-write`.

**Changed files only:** `nextaudit --changed-since origin/main` still scans the whole project (rules need
cross-file context) but reports and gates on findings in files that differ from the merge-base of the ref
and `HEAD`, plus uncommitted and untracked files. Handy for PR checks on large codebases. Whole files count: every finding in an edited (or renamed) file is reported, not only lines you touched. A finding that
points at an unchanged file (say, `next.config.js` missing headers because of a change elsewhere) is
hidden, so keep a full scan on `main`. In CI, fetch the base ref (`fetch-depth: 0`); an unknown or
unreachable ref exits 2. Works with `--baseline`; not with `--baseline-write`.

**Monorepos:** point nextaudit at the workspace root. When the root is not a Next.js app itself and declares
workspaces (`workspaces` in `package.json`, or `packages:` in `pnpm-workspace.yaml`), every workspace directory that
depends on `next` or has a `next.config.*` is scanned as its own app. Findings carry root-relative paths
(`apps/web/app/actions.ts`) and an `app` field, the report ends with a per-app summary (`apps[]` in `--json`), and
`--baseline` / `--changed-since` / SARIF work unchanged. Each app gets its own `next` version: from its
`node_modules`, or from the root lockfile (its pnpm importer / nested npm install), as long as it fits the app's
declared range. Notes: `ignore` globs are relative to the scanned root (`apps/legacy/**`); the root
`nextaudit.config.json` applies to every app (per-app config files are ignored, with a warning); plain
libraries such as `packages/ui` are not scanned; a root that is itself a Next.js app is scanned as one project.
Use `nextaudit apps/web` to scan a single app.

**Baseline:** `nextaudit --baseline-write` snapshots today's findings into `nextaudit-baseline.json`
(commit it). Each entry has a fingerprint built from the rule, file, normalised source line and
message, so it survives unrelated edits that only shift line numbers. Then run
`nextaudit --baseline nextaudit-baseline.json` to hide those findings: only new ones are printed and
counted toward `--fail-on`. Hidden findings are counted on stderr (and as `summary.baselined` in
`--json`), along with baseline entries that no longer match anything (fixed — refresh with
`--baseline-write`). A missing or invalid baseline file exits 2. Editing the flagged line, or
renaming/moving the file, produces a new fingerprint, and only the flagged line is hashed (not the
rest of a multi-line statement). Duplicate findings carry a positional `-n` suffix; matching is by
the hash before it, so if a baseline holds two identical findings and a third appears, the last one in
report order is shown as new. Write and read the baseline from the same scanned path, since file
paths are project-relative. NA004 and NA006 ignore volatile message text (NA006 still keys on the
detected `next@<version>`).

**Exit codes:** `0` no findings at or above `--fail-on` · `1` findings at or above `--fail-on` ·
`2` usage or configuration error.

### Sample output

Real output of `nextaudit --no-color` on [`test/fixtures/vulnerable-app`](./test/fixtures/vulnerable-app):

```text
.env.local
  8:1     HIGH      NA002  `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` is exposed to the browser but its name suggests a credential (SERVICE_ROLE)
  9:1     HIGH      NA002  `NEXT_PUBLIC_STRIPE_SECRET_KEY` is exposed to the browser but its name suggests a secret (SECRET)
  10:1    CRITICAL  NA002  `NEXT_PUBLIC_DATABASE_URL` is exposed to the browser but its value looks like a database URL with credentials

package.json
  8:1     CRITICAL  NA006  next@14.1.0 (package.json) is affected by 37 known advisories (4 critical, 13 high, 16 medium, 4 low), including CVE-2026-75604 (GHSA-p293-qw3h-jr36), CVE-2025-29927 (GHSA-f82v-jwr5-mffw) — "Next.js: Unauthenticated Remote Code Execution on windows-hosted servers"
                           → Upgrade next to 15.5.29 or later (the lowest version with no known advisories in nextaudit's database, updated 2026-12-09), e.g. `npm install next@15.5.29`.

app/actions.ts
  7:8     HIGH      NA001  Server action `createPost` performs prisma.post.create() without checking the session or user
  14:14   HIGH      NA001  Server action `deleteComment` performs prisma.comment.delete() without checking the session or user
  19:8    HIGH      NA001  Server action `chargeCustomer` performs fetch(…, { method: 'POST' }) without checking the session or user

app/admin/page.tsx
  7:3     HIGH      NA001  Server action `banUser` performs prisma.user.update() without checking the session or user

app/api/admin/users/route.ts
  5:8     HIGH      NA003  Route handler `GET /api/admin/users` is protected only by middleware.ts and never checks the session itself (middleware bypass, e.g. CVE-2025-29927, exposes it)

app/dashboard/billing/actions.ts
  6:8     MEDIUM    NA003  Server action `getInvoices` under /dashboard/billing is protected only by middleware.ts and never checks the session itself — server actions can be invoked directly
  11:8    HIGH      NA001  Server action `cancelSubscription` performs prisma.subscription.update() without checking the session or user

components/Comment.tsx
  8:12    HIGH      NA005  dangerouslySetInnerHTML renders HTML where `body` is not sanitized

lib/analytics.ts
  5:41    HIGH      NA002  `NEXT_PUBLIC_ANALYTICS_ADMIN_TOKEN` is referenced in code and inlined into the client bundle, but its name suggests a secret (TOKEN)

pages/api/admin/export.ts
  5:1     HIGH      NA003  API route `/api/admin/export` is protected only by middleware.ts and never checks the session itself (middleware bypass, e.g. CVE-2025-29927, exposes it)

components/JsonLd.tsx
  6:7     MEDIUM    NA005  dangerouslySetInnerHTML renders HTML where JSON.stringify() does not escape `</script>`
                           → Escape `<` so the data cannot close the <script> tag: `JSON.stringify(data).replace(/</g, '\\u003c')`.

next.config.js
  5:3     MEDIUM    NA004  headers() in next.config.js does not set: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy

How to fix
  NA001  server-action-no-auth · Server action mutates data without an auth check
         Verify the session at the top of the action (e.g. `const session = await auth(); if (!session) throw new Error("Unauthorized")`) and check that the user may modify this resource.
         https://github.com/Itishanan/nextaudit/blob/main/docs/rules/NA001.md
  NA002  public-env-secret · Secret exposed through a NEXT_PUBLIC_ environment variable
         Remove the NEXT_PUBLIC_ prefix and read the variable only in server code (route handlers, server actions, server components). NEXT_PUBLIC_ values are inlined into the client JavaScript bundle at build time. Rotate the secret if it was ever deployed.
         https://github.com/Itishanan/nextaudit/blob/main/docs/rules/NA002.md
  NA003  middleware-only-auth · Auth enforced only in middleware
         Re-check the session inside the handler/action (defense in depth), ideally through a shared data-access-layer helper such as `verifySession()`. Keep middleware for redirects only, and upgrade Next.js to a patched version.
         https://github.com/Itishanan/nextaudit/blob/main/docs/rules/NA003.md
  NA004  missing-security-headers · Missing HTTP security headers
         Return the missing headers from `async headers()` in next.config (source: "/(.*)") or set them in middleware/proxy (required for nonce-based CSP).
         https://github.com/Itishanan/nextaudit/blob/main/docs/rules/NA004.md
  NA005  dangerous-html · dangerouslySetInnerHTML with unsanitized input
         Sanitize with DOMPurify (`isomorphic-dompurify` on the server) or sanitize-html right where the value is rendered, or render the content as text / Markdown components instead.
         https://github.com/Itishanan/nextaudit/blob/main/docs/rules/NA005.md
  NA006  vulnerable-next-version · Next.js version with known vulnerabilities
         Upgrade `next` to a patched release.
         https://github.com/Itishanan/nextaudit/blob/main/docs/rules/NA006.md

✖ 16 issues (2 critical, 11 high, 3 medium) in 11 of 15 scanned files
  next@14.1.0 · 145ms
```

## Rules

| ID                             | Name                       | Severity                            | Detects                                                                                                                                                     |
| ------------------------------ | -------------------------- | ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [NA001](./docs/rules/NA001.md) | `server-action-no-auth`    | high                                | Server actions that write data (ORM, SQL, Firebase, fs, non-GET `fetch`) without any auth/session check, following helpers across files                     |
| [NA002](./docs/rules/NA002.md) | `public-env-secret`        | high · critical by value            | Secret-looking `NEXT_PUBLIC_*` variables in `.env*` and code; secret-shaped values (Stripe, Supabase `service_role` JWTs, GitHub, AWS, PEM keys, DB URLs)   |
| [NA003](./docs/rules/NA003.md) | `middleware-only-auth`     | high · medium for read-only actions | Route handlers, Pages API routes and server actions under middleware-protected paths that never re-check the session (CVE-2025-29927 class)                 |
| [NA004](./docs/rules/NA004.md) | `missing-security-headers` | medium                              | Missing CSP, X-Frame-Options / `frame-ancestors`, HSTS, X-Content-Type-Options, Referrer-Policy (next.config, middleware, vercel.json)                      |
| [NA005](./docs/rules/NA005.md) | `dangerous-html`           | high · medium for JSON-LD           | `dangerouslySetInnerHTML` with values not passed through DOMPurify / sanitize-html; `JSON.stringify` without `<` escaping                                   |
| [NA006](./docs/rules/NA006.md) | `vulnerable-next-version`  | worst matching advisory             | Installed / locked / declared `next` version inside a reviewed GitHub Security Advisory range, with the minimum safe upgrade                                |
| [NA007](./docs/rules/NA007.md) | `open-redirect`            | medium                              | `redirect()` / `permanentRedirect()` from `next/navigation` called with values from `searchParams`, route `params` or form data                             |
| [NA008](./docs/rules/NA008.md) | `ssrf`                     | high                                | `fetch()` / `axios` / `got` / `undici` called with a URL from the request body, query, route `params` or form data                                          |
| [NA009](./docs/rules/NA009.md) | `unsafe-remote-images`     | medium                              | `images.remotePatterns` with `hostname: '**'` (or `**.com`-style suffixes), wildcards in `images.domains`                                                   |
| [NA010](./docs/rules/NA010.md) | `production-source-maps`   | low                                 | `productionBrowserSourceMaps: true` in next.config                                                                                                          |
| [NA011](./docs/rules/NA011.md) | `auth-route-rate-limit`    | medium                              | login / signup / password-reset / OTP route handlers, API routes and server actions that never call a rate limiter                                          |
| [NA012](./docs/rules/NA012.md) | `insecure-cookies`         | medium                              | session / token cookies set with `cookies().set()` or `response.cookies.set()` without `httpOnly`, `secure` or `sameSite`                                   |
| [NA013](./docs/rules/NA013.md) | `ssr-props-no-auth`        | high                                | Pages Router `getServerSideProps` that loads data on admin / account pages without a session check, or returns password hashes, API keys or tokens in props |
| [NA014](./docs/rules/NA014.md) | `api-method-auth-gap`      | high                                | Pages Router API routes that check the session for some `req.method` branches (e.g. GET) but write data in a POST / PUT / PATCH / DELETE branch without one |

Each rule page explains what is detected, why it matters, how to fix it, configuration,
suppression and known limitations.

## GitHub code scanning (SARIF)

```yaml
# .github/workflows/nextaudit.yml
name: nextaudit
on: [push, pull_request]

jobs:
  nextaudit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      # Until the npm release: install the tagged version from source, outside the workspace.
      # After it is published, replace these two steps with `npx nextaudit@0.3.0 ...`.
      - name: Install nextaudit
        run: |
          git clone --depth 1 --branch v0.3.0 https://github.com/Itishanan/nextaudit "$RUNNER_TEMP/nextaudit"
          cd "$RUNNER_TEMP/nextaudit" && npm ci
      - name: Scan
        run: node "$RUNNER_TEMP/nextaudit/dist/cli.js" . --sarif -o nextaudit.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: nextaudit.sarif
          category: nextaudit
      # Optional: also fail the build on high/critical findings
      - run: node "$RUNNER_TEMP/nextaudit/dist/cli.js" . --fail-on high
```

### The composite action

The repository ships a composite action that does all of the above in one step. It is on `main`
and will get a stable tag with the next release. Until then pin a full commit SHA (`@main` runs
unreviewed code in a job that holds `security-events: write`):

```yaml
jobs:
  nextaudit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF
    steps:
      - uses: actions/checkout@v7
      - uses: Itishanan/nextaudit@<commit-sha>
        with:
          fail-on: high
```

| Input          | Default | Description                                                                         |
| -------------- | ------- | ----------------------------------------------------------------------------------- |
| `path`         | `.`     | Directory of the Next.js app, relative to the workspace                             |
| `fail-on`      | _empty_ | `critical`, `high`, `medium`, `low` or `none`; empty uses `failOn` from your config |
| `config`       | _empty_ | Path to a `nextaudit.config.json`                                                   |
| `upload-sarif` | `true`  | Upload SARIF to code scanning (needs `security-events: write`)                      |

Outputs: `findings` (count) and `sarif-file`. A findings table (first 50 rows) is added to the job summary. The
SARIF upload runs even when the `fail-on` gate fails the job; on fork and Dependabot PRs (read-only token) an upload failure does not fail the job. The action builds nextaudit from its
own checkout (the package is not on npm yet), which adds an `npm ci` + build to every run.

Findings then show up under **Security → Code scanning** and as PR annotations. SARIF results carry
`security-severity` scores so GitHub buckets them as critical / high / medium / low, and file paths
are relative to the working directory, so scanning `apps/web` from the repo root just works. The
SARIF output is validated against the official OASIS SARIF 2.1.0 schema in the test suite.

## Configuration

`nextaudit.config.json` in the scanned directory (or `--config <file>`):

```jsonc
{
  // Disable a rule ("off") or change its severity. Keys are ids or names.
  "rules": { "NA004": "off", "dangerous-html": "medium" },

  // Extra glob patterns to skip (node_modules, .git, .next, .vercel, .turbo, .swc, out, dist, build, coverage, storybook-static are always skipped)
  "ignore": ["scripts/**", "**/*.stories.tsx"],

  // Your own auth helpers; * is a wildcard. Extends the built-in list.
  "authFunctions": ["requireOrgMember", "assertCan*"],

  // Your own HTML sanitizers. Extends the built-in list.
  "sanitizers": ["renderSafeMarkdown"],

  // NEXT_PUBLIC_ variables that are public by design.
  "publicEnvAllowlist": ["NEXT_PUBLIC_MAPTILER_KEY"],

  // Server actions that are intentionally public (sign-in, newsletter, …). Extends the defaults.
  "publicActions": ["joinBeta"],

  // Your own rate-limit helpers (NA011); * is a wildcard.
  "rateLimitFunctions": ["enforceLimit", "throttle*"],

  // Exit non-zero at or above this severity (CLI --fail-on wins).
  "failOn": "high",
}
```

_(The real file must be plain JSON — no comments.)_

### Editor autocompletion

A JSON schema ships with the package. Point `$schema` at it for completion, hover docs and
validation in VS Code, JetBrains and any editor that understands JSON Schema:

```json
{
  "$schema": "./node_modules/nextaudit/schema/nextaudit.config.schema.json",
  "rules": { "NA004": "off" }
}
```

Without a local install, use
`https://raw.githubusercontent.com/Itishanan/nextaudit/main/schema/nextaudit.config.schema.json`.

### Inline suppressions

```ts
// nextaudit-ignore NA001 -- authenticated by the webhook signature check below
export async function handleWebhook(body: string, signature: string) {}
```

- `nextaudit-ignore NA001, NA005` silences those rules on the same line and the next line.
- `nextaudit-ignore` without ids silences every rule on those lines.
- `nextaudit-ignore-file NA004` silences a rule for the whole file.
- Works in any comment style: `//`, `/* */`, `{/* */}` in JSX, `#` in `.env` files.

Please leave a reason after `--` — future you will thank you.

## Programmatic API

```ts
import { audit, formatSarif, rules } from 'nextaudit';

const result = await audit('apps/web', { config: { rules: { NA004: 'off' } } });
for (const f of result.findings)
  console.log(f.ruleId, f.severity, `${f.file}:${f.line}`, f.message);
```

## How it works

nextaudit walks the project (skipping `node_modules`, `.next`, build output), parses every
JS/TS/JSX/TSX file once with [`@babel/parser`](https://babeljs.io/docs/babel-parser) and runs
each rule over the ASTs. Rules resolve relative and `@/` / `~/` imports to follow auth helpers
across files. Nothing is executed and nothing leaves your machine.

**Why `@babel/parser`?** It parses TypeScript, JSX and the newest syntax with error recovery, gives
exact line/column locations, and is small: nextaudit's entire runtime dependency tree is 6
packages (about 6 MB), all plain JavaScript. The TypeScript compiler API would add a 23 MB
dependency to every `npx` run for type information the rules don't need, and SWC ships
platform-specific native binaries.

**Precision over recall.** Every rule is heuristic and tuned to avoid false positives — see
_Limitations_ on each rule page. A clean report is not a security guarantee; use nextaudit alongside
code review, `npm audit` / Dependabot and runtime testing.

## Roadmap

Open redirects, SSRF, wildcard image `remotePatterns`, production source maps, auth-route rate
limiting, insecure cookies, a first-party GitHub Action, baselines, monorepos, a plugin API… see
[ROADMAP.md](./ROADMAP.md).

## Contributing

Contributions are welcome — rule ideas especially. Read [CONTRIBUTING.md](./CONTRIBUTING.md),
open a [rule request](https://github.com/Itishanan/nextaudit/issues/new?template=rule_request.yml)
or a [bug report](https://github.com/Itishanan/nextaudit/issues/new?template=bug_report.yml).
Found a vulnerability in nextaudit itself? See [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE) © 2026 Abdul Hanan
