# Sanitize Delta

## ADDED Requirements

### Requirement: Namespaced selectors are classified by their prefix

`ClassifySelector(value)` SHALL return a policy selector's placeholder kind and
the lowest sanitization level that masks it. A selector carrying a `tag:`,
`group:`, `ipset:`, `svc:`, or `posture:` prefix SHALL be classified by that
prefix before any other test, SHALL use the prefix without its colon as its
kind, and SHALL be masked from `strict`. Each kind SHALL be an exported
constant.

#### Scenario: A service selector uses its prefix as its kind

- **WHEN** `ClassifySelector("svc:web")` is called
- **THEN** it returns `("svc", Strict)`

#### Scenario: A SCIM group stays a group

- **WHEN** `ClassifySelector("group:eng@example.com")` is called
- **THEN** it returns `("group", Strict)`, not the `login` kind

### Requirement: Unprefixed identities are classified by shape

An IP address SHALL be kind `ip` and a CIDR prefix kind `cidr`. Any other
unprefixed value containing `@` SHALL be kind `login`, and anything else kind
`hostname`. All four SHALL be masked from `identity`.

#### Scenario: Identities are masked from identity

- **WHEN** `ClassifySelector` is given `100.64.0.1`, `10.0.0.0/8`,
  `alice@example.com`, and `db`
- **THEN** it returns `ip`, `cidr`, `login`, and `hostname`, each with
  `Identity`

### Requirement: Wildcards, autogroups, and the empty selector are never masked

`*` SHALL be kind `wildcard` and an `autogroup:` selector kind `autogroup`,
and neither SHALL be masked at any level. The empty string SHALL have no kind
and SHALL never be masked.

#### Scenario: Wildcards and autogroups are never masked

- **WHEN** `ClassifySelector` is given `*` and `autogroup:member`
- **THEN** it returns `("wildcard", Off)` and `("autogroup", Off)`

### Requirement: Sanitizer.Selector masks a selector by its classification

`Sanitizer.Selector(value)` SHALL return the value unchanged when its
classification is never masked, and SHALL return a namespaced selector
unchanged below `strict`. Otherwise it SHALL return `Value(kind, v)`, where `v`
is the canonical text of an IP address or CIDR prefix and the value itself for
every other kind. With sanitization off, identity kinds SHALL still pass
through `Value`, which returns them unchanged.

#### Scenario: A service selector is masked only at strict

- **WHEN** `Selector("svc:web")` is called at `identity` and at `strict`
- **THEN** `identity` returns `svc:web`, and `strict` returns a placeholder
  beginning `svc-`

#### Scenario: An IP is registered in canonical form

- **WHEN** `Selector("2001:DB8::1")` is called at `identity`
- **THEN** it returns the same placeholder as `Value("ip", "2001:db8::1")`
