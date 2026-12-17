# Edit Delta

## MODIFIED Requirements

### Requirement: ipset add accepts every control-plane member form

The edit capability's `ipset add` SHALL accept a repeatable `--member` whose
value is a CIDR prefix or bare address, an address range `A-B` whose ends
parse as addresses of one family with `A` not after `B`, `host:<alias>`,
`ipset:<name>`, `autogroup:internet`, or `add <member>` / `remove <member>`
wrapping any of those. CIDR, address, and range values SHALL be
canonicalized; `host:` and `ipset:` targets, `autogroup:internet`, and the
operation word SHALL be kept as written. Any other `autogroup:` target SHALL
be refused with exit 2 and an error naming `autogroup:internet` as the only
autogroup an ipset accepts. `--cidr` SHALL remain available and SHALL accept
only the CIDR prefix form with the same canonicalization and error text as
before. The two flags MAY be combined and members SHALL be appended in
argument order. A member already present in its canonical form SHALL NOT be
appended again.

#### Scenario: A nested reference and a range are authored

- **WHEN** `ipset add --name ipset:x --member ipset:base --member 10.0.0.1-10.0.0.9`
  runs against a policy defining `ipset:base`
- **THEN** `ipsets["ipset:x"]` holds `["ipset:base", "10.0.0.1-10.0.0.9"]`
  and repeating the command reports `no_changes`

#### Scenario: --cidr still rejects a bare address

- **WHEN** `ipset add --name ipset:x --cidr 10.0.0.1` runs
- **THEN** the command exits 2 with `ipset member "10.0.0.1" is not a CIDR
  prefix: netip.ParsePrefix("10.0.0.1"): no '/'`, exactly as before

#### Scenario: autogroup:internet is authored under an operation

- **WHEN** `ipset add --name ipset:egress --member "add autogroup:internet"
  --member "remove 8.8.8.0/24"` runs
- **THEN** `ipsets["ipset:egress"]` holds `["add autogroup:internet",
  "remove 8.8.8.0/24"]` and repeating `--member "add  autogroup:internet"`
  reports `no_changes`

#### Scenario: Another autogroup is refused

- **WHEN** `ipset add --name ipset:x --member "add autogroup:member"` runs
- **THEN** the command exits 2 with an error naming `autogroup:internet` as
  the only autogroup an ipset accepts, and the file is unchanged
