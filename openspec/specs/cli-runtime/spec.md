# CLI Runtime Specification

## Purpose

Defines the runtime contract `tsacl` shares with the other ax-go tools:
structured errors, output-mode resolution, correlation metadata, discovery,
dry-run, approval, and an MCP server.

## Requirements

### Requirement: Failures write one structured error to stderr

Every non-zero exit SHALL write exactly one minified JSON error line to
stderr, carrying `tool: "tsacl"` and a non-empty `error_code`. The exit code
SHALL keep the existing scheme: 0 success, 1 failure or verdict, 2 usage or
interruption, 10 indeterminate. A control-plane 429 SHALL set `retryable` and
`retry_after_seconds`. A credential SHALL NOT appear in the error message.

#### Scenario: Usage error

- **WHEN** an unknown command or a bad flag is given
- **THEN** the command exits 2 and stderr holds one JSON error line

#### Scenario: Indeterminate verdict

- **WHEN** `check` cannot establish reachability
- **THEN** the command exits 10 and stderr holds one JSON error line

#### Scenario: Interrupted upload

- **WHEN** `upload` is cancelled by an interrupt
- **THEN** the command exits 2, not 1

#### Scenario: Rate limited

- **WHEN** the control plane answers 429 with a retry delay
- **THEN** the error has `retryable: true` and `retry_after_seconds`

### Requirement: Output mode resolves from flag, environment, then human

`--format` SHALL default to unset. An explicit `--format` wins; otherwise
`AGENT_MODE` set to a truthy value selects JSON; otherwise the mode is human.
A non-terminal stdout SHALL NOT select JSON.

#### Scenario: Piped output stays human

- **WHEN** `tsacl --file f normalize` runs with stdout piped and `AGENT_MODE`
  unset
- **THEN** stdout is the bare policy bytes

#### Scenario: Agent mode selects JSON

- **WHEN** `AGENT_MODE=1 tsacl --file f lint` runs
- **THEN** stdout is the JSON result envelope

### Requirement: JSON output carries correlation metadata

In JSON mode the result envelope and every watch NDJSON record SHALL carry an
optional `meta` object with `trace_id`, `span_id`, and, when supplied,
`idempotency_key`. With `meta` removed, the output SHALL be byte-identical to
the output before this change, and `schema_version` SHALL stay `"1"`. Sanitized
output SHALL pass `meta` through unchanged.

#### Scenario: Meta is additive

- **WHEN** `tsacl --format json check` runs
- **THEN** the envelope has `meta.trace_id`, and stripping `meta` yields the
  prior golden bytes

### Requirement: Discovery commands describe the tool

`tsacl __schema` SHALL emit the ax-go schema, and `tsacl __schema --as=mcp`
SHALL emit the MCP tool list without any noun parent (`grant`, `group`,
`ipset`, `ssh`, `nodeattr`, `tag-owner`, `host`, `posture`, `auto-approver`).

#### Scenario: MCP schema excludes parents

- **WHEN** `tsacl __schema --as=mcp` runs
- **THEN** no noun parent appears and `check` does

### Requirement: The native schema changes additively

`tsacl -schema` SHALL remain the `tsacl`-native document and SHALL differ from
its prior form only by the added `dry-run`, `yes`, `idempotency-key`, and
`max-policy-bytes` flags and the `format` default. `--version` SHALL report a
usable version for a `go install` build and for an unflagged build.

#### Scenario: Native schema diff

- **WHEN** `tsacl -schema` is compared with the prior golden
- **THEN** only the four flag entries and the `format` default differ

### Requirement: Dry-run rehearses a write without performing it

`--dry-run` SHALL be accepted on every command that writes the policy file,
the state file, or the control plane. The envelope SHALL report
`dry_run: true` and the would-be diff. `--file` and `.tsacl-state.json` SHALL
be byte-identical before and after. Read-only commands SHALL accept the flag
as a no-op. The single-dash spellings `-dry-run`, `-yes`, and
`-idempotency-key` SHALL be accepted.

#### Scenario: Typed edit rehearsed

- **WHEN** `tsacl --dry-run host set web 100.64.0.10` runs
- **THEN** the file hash is unchanged and the envelope reports the diff

### Requirement: The MCP server exposes the command tree over stdio

`tsacl mcp-server` SHALL serve the command tree as MCP tools over stdio, with
each call isolated from the previous one. A `tools/call` of `check` SHALL
return the result envelope. A verdict exit (1 or 10) SHALL return the envelope
fields it can, not only the error. Credentials SHALL be read from the
environment, and output SHALL never be written to the process stdout outside
the protocol.

#### Scenario: Tool call returns the envelope

- **WHEN** a client calls the `check` tool
- **THEN** the result is the JSON envelope for that call

#### Scenario: Calls do not share state

- **WHEN** two calls run on one server
- **THEN** the second sees no sanitizer or result state from the first

### Requirement: Library error codes reach the envelope with the CLI's message

When a `policycore` error is in a failure's error chain, the JSON error
line SHALL carry that error's `error_code`, `actionable_fix`, and
`retryable`. The line SHALL also carry `tool: "tsacl"` and the full
top-level message, including every prefix the CLI added.

#### Scenario: A bad roster entry

- **WHEN** `--roster` names a file whose two logins collide after
  lowercasing
- **THEN** stderr holds one JSON error line with `error_code`
  `roster_entry_invalid`, a non-empty `actionable_fix`, a `message` that
  begins `could not load --roster`, and exit code 2

#### Scenario: An invalid ipset member

- **WHEN** `tsacl ipset add --name ipset:a --member bogus` runs against a
  valid policy
- **THEN** the error code is `ipset_member_invalid`, and the exit code is 2
  as before

### Requirement: Sanitization covers library errors

With a non-off sanitization level, the error line's `message` SHALL be the
sanitized top-level text even when a `policycore` error is in the chain.
No envelope field SHALL carry unsanitized text from a nested error.

#### Scenario: A sanitized roster failure

- **WHEN** `--sanitize identity` is set and `--roster` rejects
  `ada@example.com`
- **THEN** the error line contains no occurrence of `ada@example.com`, and
  `error_code` is still `roster_entry_invalid`

### Requirement: Malformed HuJSON input exits 2 on every command

A `--file` policy, a `merge` input, or a `lint --config` file that is not
valid HuJSON SHALL fail with `error_code` `config_invalid` and exit code 2
on every command that reads it. The message SHALL keep hujson's line and
column detail.

#### Scenario: An edit on a malformed policy

- **WHEN** `tsacl --file bad.hujson ipset add --name ipset:a --member
  10.0.0.1` runs and `bad.hujson` is `{"grants": [,}`
- **THEN** it exits 2, not 1, with `error_code` `config_invalid`

#### Scenario: A merge of a malformed base

- **WHEN** `tsacl merge --base bad.hujson --add ok.hujson` runs
- **THEN** it exits 2 with `error_code` `config_invalid`

### Requirement: --max-policy-bytes bounds every HuJSON input read

The persistent flag `--max-policy-bytes` SHALL set the read limit for the
`--file` policy, every `merge` input, `lint --config`, and each
`test --watch` poll. Its default is 16777216. An input larger than the
limit SHALL fail with `error_code` `config_too_large` and exit code 2
before it is parsed, except on a `test --watch` poll after the startup
read. `--roster` SHALL NOT be bounded.

#### Scenario: The default limit

- **WHEN** `tsacl --file big.hujson lint` runs and `big.hujson` is
  16777217 bytes
- **THEN** it exits 2 with `error_code` `config_too_large` and nothing is
  written to stdout

#### Scenario: A raised limit

- **WHEN** the same command runs with `--max-policy-bytes 33554432`
- **THEN** the file is read and linted

#### Scenario: A raised limit reaches the control-plane commands

- **WHEN** `validate`, `plan`, `upload`, `upload --dry-run`, or
  `lint --online-validation` runs on a 16777217-byte `--file` with
  `--max-policy-bytes 33554432`
- **THEN** the policy is read and submitted to the control plane, and
  without the flag it exits 2 with `error_code` `config_too_large` before
  any request carries the policy

#### Scenario: An out-of-range limit

- **WHEN** `--max-policy-bytes` is `0`, negative, or above `1073741824`
- **THEN** the command exits 2 with `error_code` `config_max_bytes_invalid`
  before any file is read

### Requirement: An oversize watch poll does not end the watch

A `test --watch` poll after the startup read SHALL treat a file larger than
`--max-policy-bytes` as an unreadable poll: it SHALL log a warning, grade
nothing for that snapshot, and keep polling.

#### Scenario: A watched file grows past the limit

- **WHEN** `test --watch` is running and the policy file is saved larger
  than the limit
- **THEN** the watch logs one warning, grades nothing for that snapshot,
  and keeps polling

### Requirement: A library error does not override an indeterminate or runtime exit

The exit code SHALL stay 10 for an indeterminate answer, and SHALL stay the
code the ax-go runtime reported for a failure outside any command, even
when a `policycore` error is also in the chain. The library's exit code 2
SHALL replace only the fallback exit code 1.

#### Scenario: Indeterminate wins

- **WHEN** a `check` failure chain carries both the indeterminate sentinel
  and a `policycore` error
- **THEN** the command exits 10
