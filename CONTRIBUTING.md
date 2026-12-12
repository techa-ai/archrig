# Contributing to ArchRig

Thanks for helping. Bug reports, policy examples, new detectors and fixes are all welcome.

## Before you start
- Security problems: do not open a public issue. Email security@archrig.com (see SECURITY.md).
- Larger changes: open an issue first so we can agree the approach.

## Making a change
1. `cd packages/core && npm install && npm run build && npm test`
2. Add or update tests for what you change. Every enforcement point must fail closed by default.
3. Keep raw secrets and personal data out of logs, the ledger and test fixtures. Use documented fake values such as `AKIAIOSFODNN7EXAMPLE`.
4. Open a pull request with a short description of what changed and why.

## Sign off
By contributing you agree your work is licensed under the Apache License 2.0. Add a `Signed-off-by:` line to each commit (`git commit -s`) to confirm the Developer Certificate of Origin (https://developercertificate.org).
