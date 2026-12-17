# Proposal: add-ipset-internet-member

## Why

`tsacl ipset add --member autogroup:internet` fails, although the control
plane accepts `autogroup:internet` as an ipset member, bare or under
`add`/`remove` (measured 2026-09-11 with `/acl/validate`, rshade/tsacl#96). A
hand-written set holding it is reported `ipset-member-invalid` by `lint`, and
`check`/`test` report any verdict that reaches it as indeterminate. The member
grammar comes from `policycore`; this is the `tsacl` half of a change shared
under the slug `add-ipset-internet-member`.

## What Changes

- `ipset add --member` accepts `autogroup:internet`, bare or as
  `add autogroup:internet` / `remove autogroup:internet`, and keeps it as
  written. Any other autogroup is refused with exit 2 and an
  `ipset_member_invalid` error naming `autogroup:internet` as the only
  autogroup an ipset accepts.
- `lint` stops reporting `ipset-member-invalid` for the member.
- `check` and `test` resolve a set holding it to the public address space,
  trimmed by any `remove`, so `["add autogroup:internet", "remove 8.8.8.0/24"]`
  leaves `8.8.8.8` not reachable and `1.1.1.1` reachable.
- `--help`, `--schema`, the lint catalog, and the README name the form.

## Capabilities

### New Capabilities

<!-- None. -->

### Modified Capabilities

- `edit`: `ipset add` accepts the member.
- `check`: an ipset holding the member resolves in a verdict.
- `lint`: the member is not an invalid-member finding.

## Impact

- `cmd/tsacl/commands.go` and `cmd/tsacl/main.go` (help and catalog text),
  `internal/aclpolicy/lint.go` and `internal/aclpolicy/ipset_members.go`
  (catalog and remediation text), the `--schema` goldens, `README.md`.
- The parsing and resolution are `policycore`'s, changed by its half of this
  change; no new `tsacl` code path is needed.
- Machine output: the `--schema` description strings for `ipset add` and
  `ipset-member-invalid` change, and verdicts that were indeterminate become
  settled. `tsipam` adopts the library change through a release
  (rshade/tsipam#90).
