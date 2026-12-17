# Proposal

## Why

Three tools sanitize policy selectors, and each classifies them with its own
copy of the same rules: `tsacl` here, and `tailnet-audit` and `tailnet-flow` in
`tailscale-utils` (rshade/tailscale-utils#213). The copies already disagree.
For one `svc:` selector, `tsacl` names the placeholder kind `service` while
`tailnet-audit` derives `svc`, so the same selector gets two placeholders
(rshade/tsacl#95). The classification belongs in `sanitize`, which every
consumer imports.

## What Changes

- `sanitize.ClassifySelector(value)` returns a selector's placeholder kind and
  the lowest sanitization level that masks it.
- `Sanitizer.Selector(value)` classifies and masks a selector in one call.
- Exported `Kind…` constants spell each selector kind once. A namespaced kind
  is named after its prefix, so `svc:` selectors use `svc`.
- `tsacl`'s sanitizer calls the classifier and keeps only its own bracket and
  port parsing. Its strict output for an `svc:` selector changes from
  `service-…` to `svc-…`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sanitize`: classifies policy selectors and settles their placeholder kinds.

## Impact

- `pkg/policycore/sanitize`, additively: one function, one method, and the kind
  constants.
- `tsacl` strict-sanitized output: `svc:` placeholders read `svc-…` instead of
  `service-…`, and their digest changes too, because the kind is part of the
  HMAC input. Correlating them with output from earlier releases is not
  possible. Release notes name this.
- `tailnet-audit` and `tailnet-flow` adopt the classifier in
  rshade/tailscale-utils#213, after a tagged release carries it.
