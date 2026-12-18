# Ipset Delta

## MODIFIED Requirements

### Requirement: One ipset member parses into operation, kind, and canonical target

`ParseIPSetMember` SHALL accept one raw member and return its operation
(`add`, `remove`, or implicit), its kind, and its canonical target. A member
that is exactly one whitespace-separated field is implicit; exactly two fields
led by `add` or `remove` is an explicit operation on the second field; any
other shape SHALL be rejected. The target SHALL be classified as an `ipset:`
reference (non-empty name, kept as written), a `host:` alias (non-empty
alias, kept as written), the autogroup `autogroup:internet` (kept as
written), an address range `A-B` (both ends addresses of one family without
zones, `A` not after `B`, rendered from the parsed ends), a CIDR prefix
(rendered masked), or a bare address without a zone (rendered canonically),
in that order. Any other `autogroup:` target SHALL be rejected with an error
naming `autogroup:internet` as the only autogroup an ipset accepts.
`IPSetMember.String` SHALL render the operation word, when present, followed
by a space and the canonical target.

#### Scenario: A remove operation on a CIDR is canonicalized

- **WHEN** `ParseIPSetMember("remove  10.1.2.3/16")` is called
- **THEN** it returns operation `remove`, kind prefix, target `10.1.0.0/16`,
  and `String` renders `remove 10.1.0.0/16`

#### Scenario: A range keeps its ends in order

- **WHEN** `ParseIPSetMember("10.0.0.9-10.0.0.1")` is called
- **THEN** it returns an error naming the range as starting after it ends

#### Scenario: An unknown operation word is rejected

- **WHEN** `ParseIPSetMember("drop 10.0.0.0/8")` is called
- **THEN** it returns an error naming `drop` as an unsupported operation

#### Scenario: A bare address is not promoted to a prefix

- **WHEN** `ParseIPSetMember("2001:DB8::1")` is called
- **THEN** it returns kind prefix with target `2001:db8::1`

#### Scenario: autogroup:internet is a member under an operation

- **WHEN** `ParseIPSetMember("add autogroup:internet")` is called
- **THEN** it returns operation `add`, kind autogroup, target
  `autogroup:internet`, and `String` renders `add autogroup:internet`

#### Scenario: Another autogroup is not a member

- **WHEN** `ParseIPSetMember("autogroup:member")` is called
- **THEN** it returns an error naming `autogroup:internet` as the only
  autogroup an ipset accepts

### Requirement: An ipset materializes to the address space its members cover, applied in order

`ResolveIPSet` SHALL accept the name of an `IPSets` entry and the policy that
defines it and return the prefixes the set covers, as the minimal sorted
covering of the address space its members contribute. Members SHALL be
applied in list order: an implicit member and an `add` member contribute
their target's address space, and a `remove` member withdraws its target's
address space from whatever earlier members contributed, so a later `add`
re-contributes space an earlier `remove` withdrew. A target SHALL contribute
its prefix or address, every address of an inclusive range, the single
address or prefix its `host:` alias's `Hosts` entry holds, the resolved
address space of a nested `ipset:` reference, or, for `autogroup:internet`,
the public address space: every IPv4 and native IPv6 address the
`autogroup:internet` selector matches, which excludes private, Tailscale
CGNAT and ULA, loopback, link-local, multicast, and the other reserved
ranges. Like every other member, `autogroup:internet` SHALL contribute no
IPv4-mapped IPv6 address, so an IPv4 `remove` leaves no mapped twin behind.
A `remove` SHALL
withdraw a `host:` alias's address when that address lies inside the removed
range, exactly as it withdraws any other contributed address.

#### Scenario: A remove withdraws part of an added set

- **WHEN** `ipset:base` is `["10.0.0.0/8"]`, `ipset:trimmed` is
  `["add ipset:base", "remove 10.1.0.0/16"]`, and
  `ResolveIPSet("ipset:trimmed", policy)` is called
- **THEN** it returns prefixes that cover `10.2.0.5` and `10.0.0.1` and do
  not cover `10.1.0.5`

#### Scenario: A range expands to the addresses between its ends

- **WHEN** `ipset:rng` is `["10.5.0.1-10.5.0.9"]` and
  `ResolveIPSet("ipset:rng", policy)` is called
- **THEN** it returns prefixes that cover `10.5.0.1`, `10.5.0.4`, and
  `10.5.0.9` and do not cover `10.5.0.0` or `10.5.0.10`

#### Scenario: A host reference resolves through Hosts and is removable

- **WHEN** `Hosts` maps `gw` to `10.9.0.1`, `ipset:h` is `["host:gw"]`,
  `ipset:cut` is `["add host:gw", "remove 10.9.0.0/24"]`, and both are
  resolved
- **THEN** `ipset:h` covers `10.9.0.1` and `ipset:cut` covers nothing

#### Scenario: A later add re-contributes removed space

- **WHEN** `ipset:readded` is `["add 198.51.100.0/24",
  "remove 198.51.100.0/24", "add 198.51.100.2-198.51.100.3"]` and
  `ResolveIPSet("ipset:readded", policy)` is called
- **THEN** it returns exactly `[198.51.100.2/31]`

#### Scenario: The shared fixture resolves as tsipam resolves it

- **WHEN** the `operations` policy fixture `tsipam`'s `check-policy`
  tests commit is resolved set by set
- **THEN** `ipset:base` covers exactly `192.0.2.0/24`, `ipset:trimmed`
  exactly `192.0.2.0/25`, `ipset:empty` nothing, and `ipset:readded` exactly
  `198.51.100.2/31` — the address spaces `tsipam`'s golden report records

#### Scenario: autogroup:internet contributes the public space and a remove trims it

- **WHEN** `ipset:x` is `["add autogroup:internet", "remove 8.8.8.0/24"]`
  and `ResolveIPSet("ipset:x", policy)` is called
- **THEN** it returns prefixes that cover `1.1.1.1` and `2606:4700::1111`
  and do not cover `8.8.8.8`, `::ffff:8.8.8.8`, `10.0.0.1`,
  `100.101.102.103`, or `fd7a:115c:a1e0::1`

## REMOVED Requirements

### Requirement: An ipset that cannot be materialized is an error, never a partial set

**Reason**: Its scenario "A member the wire accepts but the grammar does not
is an error" pinned `autogroup:internet` as unparseable, and the grammar now
accepts it, so no member fits that scenario. A MODIFIED block cannot drop a
scenario, so the requirement is replaced whole.
**Migration**: Two requirements added below carry it, every condition and
every other scenario unchanged: "An ipset with a member it cannot materialize
is an error, never a partial set" (unreadable members, with the dropped
scenario replaced by one for an autogroup other than `autogroup:internet`) and
"Ipset resolution is bounded and cycle-safe" (cycles, depth, expansion, and
the diamond).

## ADDED Requirements

### Requirement: An ipset with a member it cannot materialize is an error, never a partial set

`ResolveIPSet` SHALL return an error naming the set and the member position,
and no prefixes, when a member does not parse under the ipset grammar, when a
`remove` sits beside a member with no operation word (the rule
`ValidateIPSetOperations` enforces), when a `host:` alias is not in `Hosts` or
its value is not a literal address or prefix (a value naming another alias is
not followed), or when an `ipset:` reference names no `IPSets` entry.

#### Scenario: A bare alias is not a member

- **WHEN** `Hosts` maps `gw` to `10.9.0.1`, `ipset:x` is `["gw"]`, and
  `ResolveIPSet("ipset:x", policy)` is called
- **THEN** it returns an error naming member 1 and no prefixes

#### Scenario: An implicit member beside a remove is an error

- **WHEN** `ipset:mixed` is `["10.0.0.0/8", "remove 10.1.0.0/16"]` and
  `ResolveIPSet("ipset:mixed", policy)` is called
- **THEN** it returns an error naming `ipset:mixed` and both members, and no
  prefixes, because the control plane rejects the set rather than choosing
  an order for it

#### Scenario: An undefined host reference is an error

- **WHEN** `ipset:x` is `["host:missing"]` and no such host is defined
- **THEN** `ResolveIPSet("ipset:x", policy)` returns an error naming
  `host:missing`

#### Scenario: A host alias that names another alias is an error inside an ipset

- **WHEN** `Hosts` maps `a` to `b` and `b` to `10.10.20.1`, and `ipset:x` is
  `["host:a"]`
- **THEN** `ResolveIPSet("ipset:x", policy)` returns an error naming
  `host:a`, because `a`'s value is not an address or prefix

#### Scenario: An autogroup other than autogroup:internet is an error

- **WHEN** `ipset:x` is `["add autogroup:member", "remove 8.8.8.0/24"]`
- **THEN** `ResolveIPSet("ipset:x", policy)` returns an error naming member
  1, and no prefixes

### Requirement: Ipset resolution is bounded and cycle-safe

`ResolveIPSet` SHALL return an error, and no prefixes, when an `ipset:`
reference is already on the current resolution path, when nesting exceeds 128
levels, or when the expansion exceeds 65536 prefixes; the error SHALL name
the set. A set reached more than
once in one resolution through different paths SHALL be resolved once and
reused, and SHALL NOT be reported as a cycle.

#### Scenario: A cyclic ipset reference is an error and a diamond is not

- **WHEN** `ipset:a` is `["ipset:b"]` and `ipset:b` is `["ipset:a"]`, and
  separately `ipset:top` is `["ipset:left", "ipset:right"]` with both
  `ipset:left` and `ipset:right` being `["ipset:shared"]`
- **THEN** resolving `ipset:a` returns an error naming a cyclic reference,
  and resolving `ipset:top` returns `ipset:shared`'s prefixes without error
