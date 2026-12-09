# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅        |

## Reporting a vulnerability in nextaudit

Please **do not open a public issue**. Use GitHub's private vulnerability reporting instead:

👉 [Report a vulnerability](https://github.com/Itishanan/nextaudit/security/advisories/new)

Include the version, a description, reproduction steps or a minimal project, and the impact you
expect. You can expect an acknowledgement within 3 days and a status update within 7 days. Fixes
are released as a patch version and credited in the release notes unless you prefer otherwise.

Examples of issues in scope:

- crafted project files that make nextaudit execute code, read files outside the scanned directory,
  or hang indefinitely (ReDoS),
- secret values leaking into nextaudit's output (it should only ever print variable names),
- SARIF / JSON output that could inject content into a consumer.

## Not a vulnerability in nextaudit

- **A false negative** (nextaudit missed an issue in your app) or **false positive** — please open a
  regular [bug report](https://github.com/Itishanan/nextaudit/issues/new?template=bug_report.yml)
  with a minimal, sanitized example.
- **Vulnerabilities in Next.js itself** — report them to Vercel via
  [vercel/next.js security advisories](https://github.com/vercel/next.js/security/advisories/new).
- **Vulnerabilities nextaudit found in a third-party app** — report them privately to that
  project's maintainers, not here.

## Scope of the tool

nextaudit is a static, heuristic scanner. A clean report does not mean an application is secure;
use it alongside code review, dependency scanning (`npm audit`, Dependabot) and testing.
