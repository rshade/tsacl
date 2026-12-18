# Design: add-ipset-internet-member

## Context

`autogroup:internet` as a grant destination already means "every publicly
routable address": `Matcher.Matches` answers it through `IsPublicAddress`,
which reports a value public when it is global unicast, not private, and not
in Tailscale's CGNAT or ULA range. The exclusions are two prefix lists in
`address.go`, `nonPublicIPv4Prefixes` and `nonPublicIPv6Prefixes`, and
`publicPrefix` checks a whole prefix against them.

## Goals / Non-Goals

**Goals:**

- Accept exactly the member the control plane names, `autogroup:internet`, in
  every position an ipset target may appear.
- Give it one meaning across the package: the address space an ipset member
  contributes is the same space the `autogroup:internet` selector matches.

**Non-Goals:**

- Other autogroups inside an ipset. The control plane's grammar message lists
  only `autogroup:internet`, so the rest stay rejected.
- `tsipam check-policy` (rshade/tsipam#90), which consumes this through a
  release.

## Decisions

### Materialize the public space instead of returning Unresolvable

The issue specifies materialization, and it is decidable: the address space
is a fixed function of the two exclusion lists, not of tailnet state. Keeping
the member unresolvable would leave `check` reporting indeterminate for a
question the policy file answers, which is the gap the issue exists to close.

### Derive the space from the existing exclusion lists

`publicAddressSpace` builds `0.0.0.0/0` and `::/0` and removes the two lists.
One source of truth means a new exclusion lands in the selector and the ipset
member together. A test pins the property: for every sampled IPv4 and native
IPv6 address, the set covers it exactly when `publicPrefix` reports its host
prefix public.

### Contribute no IPv4-mapped IPv6 addresses

The space also drops `::ffff:0:0/96`. An earlier draft added the public IPv4
space back in mapped form, to agree with the selector, which unmaps. Review
found the hole that opened: members apply in order, and a later IPv4 `remove
8.8.8.0/24` withdraws only the IPv4 prefix, so `::ffff:8.8.8.8` stayed in the
set and `check` reported it reachable. No other ipset member covers a mapped
address either (a literal `8.8.8.0/24` never contains `::ffff:8.8.8.8`), so
leaving them out keeps every member, and every `remove`, in one model. A
mapped destination is not something a node routes on the wire.

The covering is a few dozen prefixes, far below the 65536-prefix expansion
limit, and is built per member rather than cached in package state.

### Keep the target as written and reject other autogroups by name

`autogroup:internet` has no canonical alternative spelling, so the target is
stored as given. A member such as `autogroup:member` gets its own error rather
than the generic "is not an address" text, because the author wrote a real
selector in the wrong place and the fix is specific.

The generic "is not an address, CIDR prefix, address range, host: alias, or
ipset: reference" text is not extended to list `autogroup:internet`. The
`error-contract` capability requires that text to stay byte-identical, and
every `autogroup:` target is classified before that message can be reached,
so no member it describes could have been `autogroup:internet`.

## Risks / Trade-offs

- **Machine-visible behavior change.** A consumer that relied on such a set
  being unresolvable now gets a settled verdict. That is the intended fix;
  release notes name it.
- **The control plane's exact public space is not published.** This uses the
  package's existing definition, which the `autogroup` capability already
  specifies, so the ipset member and the selector cannot disagree with each
  other even where they might disagree with the control plane.
