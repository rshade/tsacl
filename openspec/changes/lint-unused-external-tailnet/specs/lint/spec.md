# Lint Delta

## ADDED Requirements

### Requirement: Unused external tailnet aliases are info

The lint capability SHALL report one `unused-external-tailnet` finding at
info severity for each `externalTailnets` alias that no cross-tailnet
selector names. The finding SHALL locate `externalTailnets[<alias>]` and
SHALL name the alias. `-schema` SHALL list the check at info severity.

#### Scenario: An alias nothing names

- **WHEN** `externalTailnets` declares `partner` and no selector names it
- **THEN** lint reports one `unused-external-tailnet` info finding at
  `externalTailnets[partner]` naming `partner`

#### Scenario: Only the unreferenced alias is reported

- **WHEN** a grant names `partner` and `externalTailnets` also declares
  `vendor`, which no selector names
- **THEN** lint reports `unused-external-tailnet` for `vendor` and not for
  `partner`

#### Scenario: The schema lists the check

- **WHEN** `-schema` is requested
- **THEN** the lint finding catalog includes `unused-external-tailnet` at
  info severity

### Requirement: A selector that names the alias is a use

A well-formed `group://<alias>/<name>` or `tag://<alias>/<name>` selector
SHALL suppress `unused-external-tailnet` for that alias exactly when the
same selector would make `external-tailnet remove` of the alias fail
without `--force`.

#### Scenario: A grant source names the alias

- **WHEN** a grant source is `group://partner/eng` and `externalTailnets`
  declares `partner`
- **THEN** lint reports no `unused-external-tailnet` finding for `partner`

#### Scenario: A tag selector names the alias

- **WHEN** a grant destination is `tag://partner/device` and
  `externalTailnets` declares `partner`
- **THEN** lint reports no `unused-external-tailnet` finding for `partner`

#### Scenario: A non-grant position remove already refuses also suppresses the finding

- **WHEN** the only selector naming `partner` is an SSH recorder value
  `tag://partner/recorder`
- **THEN** lint reports no `unused-external-tailnet` finding for `partner`

### Requirement: An alias allow-list is not a use of the alias

An alias's `allowExternalReferencesTo` list SHALL NOT suppress
`unused-external-tailnet` for that alias.

#### Scenario: Only the allow-list is populated

- **WHEN** `partner` exists only to list `group:eng` in
  `allowExternalReferencesTo`, and no cross-tailnet selector names
  `partner`
- **THEN** lint reports `unused-external-tailnet` for `partner`

### Requirement: A selector that does not parse is not a use

A value that uses `group://` or `tag://` syntax but does not parse SHALL
NOT suppress `unused-external-tailnet` for any alias.

#### Scenario: A name-less selector leaves the alias unused

- **WHEN** `externalTailnets` declares `partner` and the only selector is
  `group://partner`
- **THEN** lint reports `unused-external-tailnet` for `partner`

### Requirement: The alias does not mark a local definition used

Suppressing or reporting `unused-external-tailnet` SHALL NOT change
whether a group, tag, host, ipset, or posture is unused when its name
equals the alias.

#### Scenario: A host that shares the alias string stays unused

- **WHEN** `hosts` defines `partner`, `externalTailnets` declares
  `partner`, a grant source is `group://partner/eng`, and no selector
  names the host
- **THEN** lint reports `unused-host` for `partner` and does not report
  `unused-external-tailnet` for `partner`

### Requirement: Sanitized output names the alias as an alias

With a non-off sanitization level, every field of an
`unused-external-tailnet` finding SHALL carry the alias placeholder that
`external-tailnet list` prints for the same alias under the same key, and
SHALL NOT carry the alias itself.

#### Scenario: Lint and list agree on the placeholder

- **WHEN** `lint` and `external-tailnet list` run with `--sanitize identity`
  and the same sanitization key on a policy whose alias `partner` nothing
  names
- **THEN** both print the same `alias-` placeholder for `partner`

#### Scenario: A host that shares the alias string keeps its own placeholder

- **WHEN** `hosts` and `externalTailnets` both define `partner`, nothing names
  either, and `lint` runs with `--sanitize identity`
- **THEN** the `unused-host` finding carries the same `hostname-` placeholder
  as it would without the alias, and the `unused-external-tailnet` finding
  carries an `alias-` placeholder

#### Scenario: An all-digit alias is hidden in the locator

- **WHEN** `externalTailnets` declares `12345`, no selector names it, and
  `lint` runs with `--sanitize identity`
- **THEN** no field of the finding contains `12345`
