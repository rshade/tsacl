# Proposal: add-ipset-internet-member

## Why

The control plane accepts `autogroup:internet` as an ipset member, alone or as
the target of an `add`/`remove` operation. `/acl/validate` names it in its own
member grammar, and both `"ipset:p": ["autogroup:internet"]` and
`"ipset:p": ["add autogroup:internet", "remove 8.8.8.0/24"]` validate `ok`
(measured 2026-09-11, rshade/tsacl#96). `ParseIPSetMember` rejects it, so
`ResolveIPSet` cannot materialize such a set, and every selector that reaches
one is `Unresolvable`. The `resolve-ipset-member-forms` change recorded this
as a known limit, carried rather than fixed; this change closes it.

This is the `policycore` half of a change shared with the `tsacl` CLI under
the slug `add-ipset-internet-member`.

## What Changes

- `ParseIPSetMember` accepts `autogroup:internet` as a target, with or without
  an operation word, as the new kind `IPSetMemberAutogroup`. The target is
  kept as written. Every other `autogroup:` target is still rejected, with an
  error that names `autogroup:internet` as the only autogroup an ipset accepts.
- `ResolveIPSet` materializes an `autogroup:internet` member as the public
  address space: the same space `IsPublicAddress` and the `autogroup`
  capability already define. A `remove` withdraws from it like any other
  target, so `["add autogroup:internet", "remove 8.8.8.0/24"]` covers
  `1.1.1.1` and not `8.8.8.8`.
- A set holding the member is therefore materializable. Selectors that reach
  it stop being `Unresolvable` and settle to a match or a non-match.

## Capabilities

### New Capabilities

<!-- None. -->

### Modified Capabilities

- `ipset`: the member grammar gains the `autogroup:internet` target; the
  materialization requirement gains its contribution; the unmaterializable
  requirement drops the carve-out that listed it.

## Impact

- `pkg/policycore/ipset.go`, `pkg/policycore/ipsetresolve.go`,
  `pkg/policycore/address.go` (the public space is derived from the
  non-public prefix lists already there), `pkg/policycore/docs/public-api.md`.
- Additive API: one new `IPSetMemberKind` constant. No signature changes.
- Behavior change for consumers: a verdict that was indeterminate because a set
  held `autogroup:internet` now resolves. `tsacl` carries its half under the
  same slug; `tsipam` adopts it through a tagged release (rshade/tsipam#90).
