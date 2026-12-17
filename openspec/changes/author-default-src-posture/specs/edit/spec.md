# Spec Delta

## ADDED Requirements

### Requirement: Edit default source posture references

The CLI SHALL support `posture default set NAME [NAME ...]` and
`posture default remove [NAME]`. Both SHALL normalize each argument with
`NormalizePostureName` and leave definition lookup to lint. Edits SHALL
preserve unrelated fields, comments and explicit rule postures.

#### Scenario: Replace defaults

- **WHEN** the user runs `posture default set linux posture:managed`
- **THEN** the CLI creates or replaces `defaultSrcPosture` with
  `["posture:linux", "posture:managed"]` and reports `ok` on change

#### Scenario: Remove one reference

- **WHEN** the user runs `posture default remove linux`
- **THEN** the CLI removes all occurrences of `posture:linux` and preserves
  the order of remaining references

#### Scenario: Clear defaults

- **WHEN** removal targets the last reference or the user omits NAME
- **THEN** the CLI prunes the emptied list unless it carries a comment,
  in which case the empty list and comment remain

#### Scenario: Repeat an edit

- **WHEN** the normalized list already matches or removal has no target
- **THEN** the CLI reports `no_changes` and preserves the file byte for byte

#### Scenario: Reject invalid input

- **WHEN** any name is invalid or the argument count is outside the usage
- **THEN** the CLI reports a usage error without writing the file
