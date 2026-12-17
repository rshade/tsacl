# Tasks

## 1. Regression tests

- [x] 1.1 In `cmd/tsacl/dryrun_test.go`, add a table over `host set`,
  `init`, `pull`, and `pull --force` on a sparse oversize `--file` with
  `--max-policy-bytes 1024`: the dry-run outcome matches the real run
  (`config_too_large` with the real path, or the overwrite refusal), the file
  is unchanged, and the rehearsal allocates well under the file size,
  measured in a child test process.
- [x] 1.2 Add `merge --dry-run` with a sparse oversize `--out`: it succeeds
  with no diff, an omission note in `message`, and an allocation budget.
- [x] 1.3 Add `pull --force` and `merge` cases whose rehearsed result is
  over the limit: no diff, and the note names the rehearsed result.
- [x] 1.4 Add the raised-limit case: a dry-run edit of a 2048-byte file gets
  its diff at `--max-policy-bytes 4096` and `config_too_large` at 1024.
  Verify 1.1 to 1.3 fail before the fix.

## 2. Bound the rehearsal

- [x] 2.1 Snapshot `--file` through `policyFiles().Limits.ReadFile`; on
  `config_too_large`, create a sparse limit + 1 byte stand-in instead of a
  copy.
- [x] 2.2 Read the private copy back under the limit, and omit the diff
  with a `message` note naming the side over the limit.
- [x] 2.3 Read `merge`'s existing `--out` under the limit in
  `rehearseMerge`, and omit the diff when it or the merged document is over
  the limit.

## 3. Verify

- [x] 3.1 `openspec validate bound-dry-run-reads --strict`, then
  `mise run build test vet cross lint`.
