# Proposal

## Why

`grant add` stores `--src` and `--dst` as opaque strings, so a
`group://` or `tag://` value is written even when it does not parse.
Matcher resolution (#21) and the unknown-alias lint (#25) already
shipped. Issue #24 is the authoring half: accept the form on purpose
and reject a prefix that cannot parse.

## What Changes

- Accept a well-formed `group://<alias>/<name>` or
  `tag://<alias>/<name>` on `grant add --src` and `--dst`, and persist
  the text unchanged.
- Reject a value with that prefix that `ParseExternalSelector` refuses.
  Exit 2 and leave the file unchanged.
- Leave a well-formed selector whose alias is absent from
  `externalTailnets` in the file. The existing
  `external-tailnet-alias-unknown` lint error remains the check.
  `grant add` already leaves undefined groups, tags, and postures to
  lint, and this selector follows that rule.
- Keep `GrantSemanticKey` as an opaque sorted-string canonicalization.
  Tests must show idempotency and distinctness for these selectors.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `edit`: `grant add` accepts well-formed cross-tailnet selectors and
  rejects a malformed `group://` or `tag://` value.

## Impact

`cmd/tsacl` grant-add validation and tests, one HuJSON golden under
`cmd/tsacl/testdata/`, and the node-sharing row in
`docs/reference/feature-support.md`. No new flag, no policycore API
change, and no change to the lint rules.
