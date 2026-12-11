# Roadmap

nextaudit grows in small, shippable steps. Each checkbox is sized to land in about a day with tests
and docs. Want to help? Pick an unchecked item, open an issue saying you're on it, and read
[CONTRIBUTING.md](./CONTRIBUTING.md).

## ✅ v0.1 — Foundations (released)

- [x] CLI with pretty, JSON and SARIF 2.1.0 output, `--fail-on`
- [x] `nextaudit.config.json` and inline `nextaudit-ignore` suppressions
- [x] NA001 server-action-no-auth
- [x] NA002 public-env-secret
- [x] NA003 middleware-only-auth
- [x] NA004 missing-security-headers
- [x] NA005 dangerous-html
- [x] NA006 vulnerable-next-version with generated GitHub advisory data

## v0.2 — More rules

- [x] NA007 open-redirect: `redirect()` / `permanentRedirect()` with values from `searchParams`, `params` or `formData`
- [x] NA007: cover `NextResponse.redirect()` / `Response.redirect()` in route handlers and middleware
- [ ] NA007: recognise allowlist / same-origin checks (`url.origin === …`, `startsWith('/')` without `//`) to avoid false positives
- [ ] NA008 ssrf: `fetch(userInput)` in route handlers and server actions (request body, query, params)
- [ ] NA008: track simple taint through local variables and template literals (`fetch(\`${base}/${id}\`)`is fine,`fetch(url)` is not)
- [ ] NA009 unsafe-remote-images: `images.remotePatterns` with `hostname: '**'` or `domains` wildcards in next.config
- [ ] NA010 production-source-maps: `productionBrowserSourceMaps: true`
- [ ] NA011 auth-route-rate-limit: login / signup / password-reset actions and routes without a rate limiter call (`ratelimit.limit`, `@upstash/ratelimit`, `arcjet`, …)
- [ ] NA012 insecure-cookies: `cookies().set()` / `response.cookies.set()` for session-like cookies without `httpOnly`, `secure` and `sameSite`
- [ ] NA012: cover `Set-Cookie` headers built by hand and `iron-session` / `jose` cookie options
- [ ] Docs page and fixture coverage for every v0.2 rule
- [ ] Publish `nextaudit.config.json` JSON schema for editor autocompletion

## v0.3 — CI-native

- [ ] `action.yml` composite GitHub Action (`uses: Itishanan/nextaudit@v0`) that runs the scan and uploads SARIF
- [ ] Action inputs: `path`, `fail-on`, `config`, `upload-sarif`; job summary with a findings table
- [ ] Baseline file: `nextaudit --baseline-write` records current findings with stable fingerprints
- [ ] Baseline mode: `--baseline nextaudit-baseline.json` reports only new findings
- [ ] `--fix` suggestions: print ready-to-paste patches for NA004 headers and NA002 renames
- [ ] `--fix` for NA005 JSON-LD (`.replace(/</g, '\\u003c')`)
- [ ] `--changed-since <git-ref>` to scan only files touched in a PR
- [ ] Markdown reporter (`--format markdown`) for PR comments

## v0.4 — Coverage & scale

- [ ] Pages Router: `getServerSideProps` returning sensitive data without auth checks
- [ ] Pages Router: API route method handling (`req.method` switch) — per-method auth analysis
- [ ] Pages Router: `next-connect` / custom API wrappers support
- [ ] Monorepo support: detect Next.js apps in workspaces (`apps/*`, `packages/*`) and report per app
- [ ] Monorepo: resolve `tsconfig.json` `paths` aliases beyond `@/` and `~/`
- [ ] Performance: parallel parsing with worker threads; benchmark on a 5k-file repo
- [ ] Performance: on-disk parse cache keyed by file hash
- [ ] Cross-file mutation detection (actions that call a data-layer function which writes)

## v0.5 — Ecosystem

- [ ] Documentation site (rules, guides, configuration) generated from `docs/`
- [ ] Plugin API: load custom rules from `nextaudit.config.json` (`"plugins": ["./rules/my-rule.js"]`)
- [ ] Rule authoring guide and `create-nextaudit-rule` template
- [ ] Shareable configs (`"extends": "nextaudit/strict"`)
- [ ] VS Code integration via SARIF viewer instructions / problem matcher
- [ ] Publish to npm with provenance (`npm publish --provenance`) from a release workflow

Ideas that don't fit a milestone yet live in
[issues labelled `rule-request`](https://github.com/Itishanan/nextaudit/issues?q=label%3Arule-request).
