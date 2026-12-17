# Check Delta

## MODIFIED Requirements

### Requirement: Ipset member forms resolve in a verdict

The check capability SHALL resolve a destination or source that names an
ipset through every member form the control plane accepts: a set with `add`
and `remove` operations matches an address the operations leave in the set
and not one they withdrew, a range matches every address between its ends
inclusive, a `host:` reference matches the aliased host's address, and
`autogroup:internet` matches every address the `autogroup:internet` selector
matches.

#### Scenario: The four measured cases report the control plane's verdicts

- **WHEN** the policy defines `hosts: {gw: 10.9.0.1}`, `ipset:base:
  ["10.0.0.0/8"]`, `ipset:trimmed: ["add ipset:base", "remove 10.1.0.0/16"]`,
  `ipset:rng: ["10.5.0.1-10.5.0.9"]`, `ipset:h: ["host:gw"]`, and a grant
  from `tag:web` to `ipset:trimmed`, `ipset:rng`, and `ipset:h` on `tcp:*`
- **THEN** `check --src tag:web --dst 10.1.0.5:80` reports `not reachable`,
  and `--dst 10.2.0.5:80`, `--dst 10.5.0.4:81`, and `--dst 10.9.0.1:82` each
  report `reachable` naming the matched grant

#### Scenario: The internet less a removed range

- **WHEN** `ipset:egress` is `["add autogroup:internet", "remove 8.8.8.0/24"]`
  and a grant from `tag:x` to `ipset:egress` covers `tcp:443`
- **THEN** `check --src tag:x --dst 8.8.8.8:443` and `--dst 10.0.0.1:443`
  report `not reachable`, and `--dst 1.1.1.1:443` reports `reachable`
