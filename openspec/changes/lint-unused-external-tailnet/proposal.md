# Proposal

## Why

`lint` already reports an unused group, tag, host, ipset, or posture, and
`external-tailnet remove` already refuses an alias a selector still names.
An `externalTailnets` alias that nothing names is the same kind of stale
definition, and lint does not say so. Operators cleaning a policy can
delete unused groups from the lint report and cannot do that for a sharing
relationship.

## What Changes

- Lint reports `unused-external-tailnet` at info severity when an
  `externalTailnets` alias is not named by any `group://<alias>/<name>` or
  `tag://<alias>/<name>` selector in the positions
  `ExternalTailnetReferences` already searches.
- An alias named by at least one such selector produces no finding from
  this check.
- The alias's own `allowExternalReferencesTo` list does not count as a use
  of the alias. That list remains a use of the local groups and tags it
  names, which is already specified.
- The alias is not inserted into the group, tag, host, ipset, or posture
  reference set, so a local definition that happens to share the alias
  string is still judged on its own.
- `-schema` advertises the new check through `LintCatalog`. The README lint
  table and the declarative-node-sharing row in the feature-support page
  name it.
- `external-tailnet remove` keeps its current reference set. This change
  asks lint the question that walk already answers. It does not add
  positions.

## Capabilities

### New Capabilities

<!-- None. -->

### Modified Capabilities

- `lint`: an `externalTailnets` alias no cross-tailnet selector names is an
  info finding, and one that a selector names is not.

## Impact

- New machine-readable finding id. Existing finding ids and severities are
  unchanged. Info does not fail a default lint run.
- No command, flag, or `policycore` API change. Alias parsing stays
  `policycore.ParseExternalSelector`.
- `internal/aclpolicy/lint.go` calls `ExternalTailnetReferences` rather than
  growing a second alias walk. Tests cover an unused alias, a referenced
  alias at each position that walk already treats as a use, and a local
  definition whose name equals the alias.
- `cmd/tsacl/testdata/schema.golden.json` grows by one catalog entry. The
  ax schema goldens do not list lint finding ids and stay as they are
  unless a regenerated diff says otherwise.
