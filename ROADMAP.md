# tsacl Strategic Roadmap

## Vision

`tsacl` is where a Tailscale policy file gets authored, checked, and shipped:
typed comment-preserving edits, local tests, reachability checks and lints, and
an ETag-guarded upload. `pkg/policycore` and `pkg/ipcalc` carry the same policy
and address logic to the sibling tools, so a fix lands once, here, and reaches
them through a tagged release. [`CONTEXT.md`](./CONTEXT.md) sets the
boundaries. The short version: static checks never need live devices, nothing
uploads without approval and a fresh ETag, and every command, flag, output, and
exported API is a contract.

Planning for this module lived in the `tailscale-utils` monorepo until the
2026-11 extraction. Open work moved here; the history stays there.

## Immediate Focus

Milestone: **2026-Q4 - Dry-run bound and policycore unblockers**. Four slots
(`CONTEXT.md` sets `target_focus_depth: 4`), filled when the board was
bootstrapped. Two items are `pkg/` changes that sibling repositories consume
through a tagged release, so a release should follow them.

- [ ] #88 `--dry-run` reads the whole policy before `--max-policy-bytes`
      applies, so an oversize file costs over 10x the memory of a real run.
      Known lines in `cmd/tsacl/dryrun.go`. [S]
      *Promoted by /roadmap sync on 2026-12-16 — a bug in the mode meant to be
      safe, with a known root cause.*
- [ ] #66 Confirm the `live-verify` environment has its tailnet secrets, then
      dispatch the `Live verify` workflow. Operator-only: it needs repository
      settings access. [S]
      *Promoted by /roadmap sync on 2026-12-16 — until it is done the live tier
      never runs.*
- [ ] #96 Accept `autogroup:internet` as an ipset member in `policycore` and
      `ipset add`. The control plane accepts it; `tsipam`'s `check-policy`
      waits on the release. [M]
      *Promoted by /roadmap sync on 2026-12-16 — unblocks rshade/tsipam#90.*
- [ ] #95 One selector-kind classifier in `pkg/policycore/sanitize`, so `tsacl`
      and the two `tailscale-utils` call sites stop disagreeing (`service-`
      versus `svc-` placeholders). A machine-output change: name it in the
      release notes. [M]
      *Promoted by /roadmap sync on 2026-12-16 — unblocks
      rshade/tailscale-utils#213.*

## Near-Term Vision

Milestone: **2027-Q1 - mise and aqua distribution**.

- [ ] #80 Publish `tsacl` to the aqua and mise registries, so it installs as
      `tsacl = "<version>"` with checksum-verified downloads. A downstream
      repository is waiting to adopt it this way. [S]

## Future Vision (Long-Term)

Milestone: **2027-Q2 - Node-sharing completion and lint spec**.

### Declarative node-sharing — the #17 epic

`externalTailnets` parsing, authoring, and the two alias lints shipped in
2026-Q4, and `policycore` resolves `group://` and `tag://` selectors. What
remains is mostly verification, and two items wait on live API access to the
feature.

- [ ] #17 Declarative node-sharing support (epic). [L]
- [ ] #24 `grant add` recognizes cross-tailnet `group://` and `tag://`
      selectors. The `policycore` matcher half shipped with #21. [S]
- [ ] #27 `lint`: `unused-external-tailnet`, the analog of `unused-group`. [S]
- [ ] #28 `check` reports cross-tailnet selectors as indeterminate (exit `10`).
      The evaluation is tested in `internal/aclpolicy`; a command-level test of
      the exit code is what remains. [S]
- [ ] #29 `validate` and `plan` carry `externalTailnets` intact. Needs a live
      response to confirm. [S]
- [ ] #30 Document node-sharing in `--schema`, `--help`, and the README,
      including the OAuth scope, which must be observed live. [S]
- [ ] #31 Two-policy double opt-in validation across both tailnets
      (deferred). [L]

### Specification debt

- [ ] #32 Specify `lint`'s `--wildcard`, `--config`, `--strict-scim-groups`,
      and `--scim-domains` flags, each with a scenario. [S]

## Completed Milestones

### 2026-Q4

The extraction quarter: `tsacl` v0.1.0 (2026-11-07), v0.2.0 (2026-11-25,
the ax-go runtime, `--dry-run`, and the upload approval gate), and v0.3.0
(2026-12-17).

- [x] #36 `policycore`: adopt ax-go contract and config errors. Closed 2026-12-17. [L]
- [x] #12 `tsacl`: table-drive the sanitizer's selector prefixes. Closed 2026-12-17. [S]
- [x] #98 `tsacl`: authoring command for `defaultSrcPosture`. Closed 2026-12-17. [S]
- [x] #97 `tsacl`: `auto-approver add/remove --service` for Services. Closed 2026-12-17. [S]
- [x] #87 `policycore`: decode and encode 4via6 prefixes in `addrspace`. Closed 2026-11-25. [S]
- [x] #37 `tsacl`: adopt the ax-go v0.7.0 CLI runtime. Closed 2026-11-09. [L]
- [x] #35 `policycore`: stop resolving `hosts` alias chains the control plane rejects. Closed 2026-10-28. [S]
- [x] #5 `tsacl`: `--sanitize` covers names in mutation messages. Closed 2026-10-28. [M]
- [x] #34 `tsacl`: lint hand-written ipset members the control plane rejects. Closed 2026-10-28. [M]
- [x] #16 `tsacl`: lint `autoapprover-siteid-collision`. Closed 2026-10-23. [S]
- [x] #23 `tsacl`: `external-tailnet add/remove/list` authoring commands. Closed 2026-10-22. [M]
- [x] #15 `tsacl`: lint `autoapprover-route-overlap`. Closed 2026-10-22. [S]
- [x] #26 `tsacl`: lint `external-tailnet-incoming-disabled`. Closed 2026-10-22. [S]
- [x] #25 `tsacl`: lint `external-tailnet-alias-unknown`. Closed 2026-10-22. [S]
- [x] #22 `tsacl`: round-trip `externalTailnets` through the HuJSON loader. Closed 2026-10-22. [M]

### 2026-Q3

- [x] #33 `tsacl`: `ipset add` accepts only CIDR members. Closed 2026-09-11. [M]
- [x] #21 `policycore`: `Matcher` resolves cross-tailnet selectors. Closed 2026-09-10. [M]
- [x] #20 `policycore`: model node-sharing types with a migration tripwire. Closed 2026-09-04. [M]
- [x] #19 `policycore`: opt-in live-verify test tier. Closed 2026-08-30. [M]
- [x] #18 `policycore`: scaffold the alpha-feature modeling pattern. Closed 2026-08-28. [M]
- [x] #14 `policycore`: 4via6 site-ID derivation primitive. Closed 2026-08-21. [M]
- [x] #13 `policycore`: CIDR-overlap comparison primitive. Closed 2026-08-21. [S]
- [x] #11 `tsacl`: `nodeattr add` and `nodeattr remove`. Closed 2026-08-17. [M]
- [x] #10 `tsacl`: `nodeAttrs` connectors join both reference walks. Closed 2026-08-17. [S]
- [x] #8 `tsacl`: OAuth client credentials for local development. Closed 2026-08-13. [M]
- [x] #6 `tsacl`: `ssh add` and `ssh remove`. Closed 2026-08-12. [M]
- [x] #7 `tsacl`: `group` and `ipset` typed editors. Closed 2026-08-12. [S]
- [x] #9 `tsacl`: HuJSON query and introspection surface. Closed 2026-08-12. [S]

## Boundary Safeguards

From [`CONTEXT.md`](./CONTEXT.md):

- Static checks answer from the policy file alone; findings that need live
  devices belong to `tailnet-audit`, and an undecidable question exits `10`.
- No upload without approval and a fresh ETag.
- No daemon; every command exits when done.
- Commands, flags, exit codes, output, and exported `pkg/` APIs change only
  through OpenSpec.
- stdout carries results only; diagnostics go to stderr.
- A `remove` never deletes authored comments with its last entry.
- `policycore` imports only ax-go's isolated packages.
