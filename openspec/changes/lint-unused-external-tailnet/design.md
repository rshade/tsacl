# Design

## Context

See proposal.md for why. Two walks already exist, and they answer
different questions.

`addExternalTailnetReferences` records local selectors inside
`allowExternalReferencesTo`, so a group or tag named only there is not
`unused-group` or `unused-tag`. `DefinitionReferences` mirrors that field.
Issue #22 added both. Neither walk means "something names this alias."

`ExternalTailnetReferences` records `group://<alias>/<name>` and
`tag://<alias>/<name>` selectors, and `RemoveExternalTailnet` refuses
without `--force` when it is non-empty. Issue #23 added that walk. It is
not `DefinitionReferences`. The issue text names the older function; the
code has since split alias identity into `ExternalTailnetReferences`.

`lintUnusedDefinitions` never loops `externalTailnets` keys, so a stale
alias is silent.

`ExternalTailnetReferences` currently sees grant `src` and `dst`, ACL
`src`/`dst` (or `users`/`ports` when the modern field is empty), SSH
`src`, `dst`, and `recorder`, test `src`/`user`, `accept`/`allow`, and
`deny`, SSH-test `src` and `dst`, and auto-approver exit nodes, routes,
and services. It does not see grant `via`, node attributes, group
members, tag owners, or ipset members.

## Goals / Non-Goals

**Goals:**

- One predicate decides whether an alias is named. Lint and remove both
  use `ExternalTailnetReferences`.
- One info finding per unnamed alias, stable order, catalogued for
  `-schema`.

**Non-Goals:**

- Adding positions to `ExternalTailnetReferences`. That would change when
  `external-tailnet remove` refuses, which is the authoring capability,
  not this check.
- Putting the alias string into the map `collectReferences` returns.
- Changing how `allowExternalReferencesTo` counts as a use of a local
  group or tag.
- Backfilling the README rows for `external-tailnet-alias-unknown` and
  `external-tailnet-incoming-disabled`. Those checks are already specified
  and absent from the table; this change adds only its own row.

## Decisions

### Call the removal walk

`lintUnusedDefinitions` asks `ExternalTailnetReferences` per alias. An
empty result is the finding. A second copy of the position list inside
`collectReferences`, which is what the issue draft described, is the
split that let `nodeAttrs` connectors escape both walks. Sharing the
function makes that split impossible for this question.

The alternative, extending `DefinitionReferences` to match alias strings,
mixes two identities in one target string. A host named `partner` and an
alias named `partner` would be the same lookup key. `RemoveExternalTailnet`
already refused that design by keeping its own walk.

### Keep the alias out of the shared reference map

`referenced["partner"] = true` would also mark host `partner`, group
`partner`, or tag `partner` used. The new finding has its own loop.

### Sort the aliases

Range over `slices.Sorted(maps.Keys(policy.ExternalTailnets))`. The older
unused loops range the map directly and are not a pattern to copy.

### Match the unused-definition finding shape

Severity `LintInfo`. Rule `externalTailnets[<alias>]`. Value is the alias.
Evidence is `external tailnet <alias> is defined but no rule references it`.
Remediation is `reference <alias>, or remove the definition`. The trace
names the alias and says no `group://` or `tag://` selector names it. It
does not reuse the generic unused-definition trace: that sentence is about
a different search, and it already claims `externalTailnets` was consulted
as a container of local selectors.

Catalog entry, placed after `unused-posture` with the other info
unused-definition checks:

`an externalTailnets alias is defined but no cross-tailnet selector names it`

### Sanitize by finding ID

Selector classification reads a bare alias as a hostname, and the locator
sanitizer leaves an all-digit segment alone because it looks like an index.
Either way lint would disagree with `external-tailnet list`, which already
uses the `alias` kind. The finding ID is the only thing that says the string
is an alias, so the output sanitizer chooses the kind from it.

`Sanitizer.Value` keeps one placeholder per raw string, so registering the
alias would relabel a host of the same name, and the `Text` sweep would
rewrite the word "external" in the prose of an alias called `external`. The
sanitizer instead takes a `Pseudonym`, which includes the kind and registers
nothing, and rebuilds the finding from it.

### Tests compare lint to the removal walk

For a set of policies, the aliases with this finding are exactly the
declared aliases for which `ExternalTailnetReferences` is empty. Fixtures
include a grant `group://`, a grant `tag://`, the SSH-recorder case remove
already refuses, an SSH test source or destination, an allow-list with no
selector, a `group://partner` value that does not parse, and a host whose
key equals the alias. That last fixture still reports `unused-host`.

## Risks / Trade-offs

- [An alias named only from grant `via` or a node attribute is reported
  unused, and remove will delete it] → Both walks already ignore those
  positions. Widening them is a separate change to remove's contract.
- [`schema.golden.json` grows by one catalog object] → Regenerate and read
  the diff. Keep it only when the added object is this check.
- [A lint golden gains the finding because its fixture declares an alias
  nothing names] → That golden is telling the truth. Read it before
  accepting it. Do not add an alias to a fixture to silence the check.
- [The ax schema goldens do not embed `lint_findings`] → Leave them unless
  a regenerated diff shows otherwise.

## Migration Plan

Policies that declare an alias no selector names gain an info line. A
default lint run still exits 0. Referencing the alias, or removing it,
clears the finding. No flag and no stored data change.

## Open Questions

None.
