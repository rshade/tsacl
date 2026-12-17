# Proposal

## Why

`--max-policy-bytes` does not bound what `--dry-run` reads. The rehearsal
copies `--file` into a private directory with an unbounded read before the
wrapped command reaches its own size check, reads the copy back in full
afterwards, and `merge --dry-run` reads the whole existing `--out` to build
its diff. An oversize policy therefore costs over ten times the memory of a
real run, in the mode meant to be safe (#88). The verdict is already right;
the bound is not.

## What Changes

- The rehearsal snapshots `--file` under `--max-policy-bytes`. A file over
  the limit is replaced in the private directory by a sparse stand-in one
  byte over the limit, so a command that reads it fails with the same
  `config_too_large` error a real run gives, naming the real path, and a
  command that only checks for the file (`init`, `pull` without `--force`)
  still refuses to overwrite it.
- The private copy is read back under the limit.
- `merge --dry-run` reads the existing `--out` under the limit.
- When the current or rehearsed content is over the limit and the command
  still succeeds (`pull --force`, `merge --out`), the envelope reports
  `dry_run: true` with no diff, and `message` says the diff was omitted and
  why.

## Capabilities

### New Capabilities

<!-- None. -->

### Modified Capabilities

- `cli-runtime`: a dry run's reads stay within `--max-policy-bytes`, it fails
  exactly where a real run would, and it omits the diff, saying so, when a
  side of the diff is over the limit.

## Impact

- `cmd/tsacl/dryrun.go` only. No flag, schema, or envelope field changes,
  and files within the limit give the same dry-run diff and bytes as before.
- `upload --dry-run` is unchanged: it already reads through the limit.
- `.tsacl-state.json` and `--roster` stay unbounded, as before.
- The `adopt-ax-go-contracts` change exempted dry-run snapshots as re-reads
  of files the command had already admitted. That premise was wrong, and
  this change replaces the exemption with the rule above.
