# Spec Delta

## ADDED Requirements

### Requirement: Grant add accepts cross-tailnet selectors

`grant add` SHALL accept `group://<alias>/<name>` and
`tag://<alias>/<name>` on `--src` and `--dst` when the value parses as
that form, and SHALL write each accepted value into the grant unchanged.

#### Scenario: A cross-tailnet source and destination are stored

- **WHEN** `grant add --src group://partner/eng --dst tag://partner/device --ip tcp:443`
  runs against a HuJSON file that already carries a comment
- **THEN** the new grant's src is `["group://partner/eng"]` and its dst is
  `["tag://partner/device"]`, and the existing comment is unchanged

#### Scenario: The same grant added twice is one grant

- **WHEN** that command runs a second time against the same file
- **THEN** the policy holds exactly one matching grant and the second run reports `no_changes`

### Requirement: Grant add rejects a malformed cross-tailnet selector

`grant add` SHALL reject a `--src` or `--dst` value that begins with
`group://` or `tag://` and does not parse as `<alias>/<name>`. The
command SHALL exit 2 and SHALL leave the file unchanged.

#### Scenario: A prefix without a name is refused

- **WHEN** `grant add --src group://partner --dst tag:web --ip tcp:443` runs
- **THEN** the command exits 2, the error names `group://partner`, and the file is unchanged

#### Scenario: A local selector is unchanged

- **WHEN** `grant add --src group:eng --dst tag:web --ip tcp:443` runs
- **THEN** the command writes that grant and applies no cross-tailnet parse check to `group:eng` or `tag:web`

### Requirement: An undeclared external alias stays a lint finding

`grant add` SHALL write a well-formed cross-tailnet selector whose alias
is absent from `externalTailnets`. It SHALL write one whose declared
alias does not set `allowIncomingConnections`. Existence and the
incoming flag stay lint findings.

#### Scenario: An unknown alias is persisted

- **WHEN** `grant add --src group://unknown-alias/eng --dst autogroup:self --ip *`
  runs and `externalTailnets` has no `unknown-alias` key
- **THEN** the command succeeds and the grant source is `group://unknown-alias/eng`

#### Scenario: A closed alias is persisted

- **WHEN** `grant add` names an alias declared without `allowIncomingConnections` set to true
- **THEN** the command writes the selector

### Requirement: Cross-tailnet selectors use grant identity

Two `grant add` results SHALL be the same grant when their cross-tailnet
selectors differ only by list order. A different alias or a different
name SHALL be a different grant.

#### Scenario: Reordered sources dedupe

- **WHEN** a grant is added with `--src group://b/eng --src tag://a/device`
  and the same pair is added again in the opposite order, with the same dst and ip
- **THEN** the policy holds one grant

#### Scenario: A different name is a second grant

- **WHEN** a second grant uses `group://partner/ops` where the first used `group://partner/eng`, and dst and ip match
- **THEN** the policy holds two grants
