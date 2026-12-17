# CLI Runtime Delta

## MODIFIED Requirements

### Requirement: Dry-run rehearses a write without performing it

`--dry-run` SHALL be accepted on every command that writes the policy file,
the state file, or the control plane. The envelope SHALL report
`dry_run: true` and the would-be diff. `--file` and `.tsacl-state.json` SHALL
be byte-identical before and after. Read-only commands SHALL accept the flag
as a no-op. The single-dash spellings `-dry-run`, `-yes`, and
`-idempotency-key` SHALL be accepted.

A dry run SHALL read no more of `--file`, or of `merge`'s existing `--out`,
than `--max-policy-bytes` plus one byte, and SHALL fail exactly where a real
run fails, with the same error naming the real path. When the current or
rehearsed content is over the limit and the command still succeeds, the
envelope SHALL report `dry_run: true` with no diff, and `message` SHALL say
the diff was omitted and whether the current file or the rehearsed result
exceeds `--max-policy-bytes`.

#### Scenario: Typed edit rehearsed

- **WHEN** `tsacl --dry-run host set web 100.64.0.10` runs
- **THEN** the file hash is unchanged and the envelope reports the diff

#### Scenario: An oversize file is rejected without being read in full

- **WHEN** `tsacl --dry-run --max-policy-bytes 1024 host set web 100.64.0.10`
  runs on a `--file` far larger than 1024 bytes
- **THEN** it exits 2 with `error_code` `config_too_large` naming the real
  path, reads no more than 1025 bytes of the file, and leaves it unchanged

#### Scenario: Commands that do not read the file keep their real-run outcome

- **WHEN** `init --dry-run` or `pull --dry-run` runs against an existing
  oversize `--file`
- **THEN** it refuses to overwrite the file exactly as a real run does
- **WHEN** `pull --force --dry-run` runs against an existing oversize
  `--file`
- **THEN** it succeeds with `dry_run: true`, no diff, and a `message` saying
  the diff was omitted because the current file exceeds the limit

#### Scenario: An oversize merge output is not read in full

- **WHEN** `merge --dry-run --base b --add a --out out` runs and `out` is
  larger than `--max-policy-bytes`
- **THEN** it succeeds with `dry_run: true`, no diff, and a `message` saying
  the diff was omitted, without reading `out` in full

#### Scenario: An oversize rehearsed result omits the diff

- **WHEN** a dry run succeeds on a file within the limit, but its result is
  over the limit, as with `pull --force` fetching a larger policy or a
  `merge` of two inputs that each fit
- **THEN** the envelope reports `dry_run: true` and no diff, and `message`
  says the rehearsed result exceeds the limit

#### Scenario: A raised limit reaches the rehearsal

- **WHEN** a dry-run typed edit runs on a 2048-byte `--file` with
  `--max-policy-bytes 4096`
- **THEN** the envelope reports the diff, and with `--max-policy-bytes 1024`
  it exits 2 with `error_code` `config_too_large`
