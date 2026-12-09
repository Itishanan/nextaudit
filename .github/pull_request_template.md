## What does this change?

<!-- One or two sentences. Link the issue: Fixes #123 -->

## Type

- [ ] New rule
- [ ] Rule fix (false positive / false negative)
- [ ] CLI / reporter / config
- [ ] Docs
- [ ] Chore / CI

## Checklist

- [ ] `npm run lint && npm run typecheck && npm test` pass locally
- [ ] Tests cover the change, including at least one "must not report" case for rule changes
- [ ] `test/fixtures/clean-app` still produces no findings
- [ ] Docs updated (`docs/rules/*.md`, README rules table) where relevant
- [ ] `CHANGELOG.md` updated under _Unreleased_
- [ ] No real secrets in code, fixtures or tests
