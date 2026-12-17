# Design

## Context

Every mutation command is wrapped by `wrapMutation`, which on `--dry-run`
calls `rehearseOnPrivateCopy`: copy `--file` and `.tsacl-state.json` into a
temporary directory, point `--file` at the copy, run the command, and diff
the copy against what was there before. The copy used `os.ReadFile`, so the
whole file was read and written before the command's own bounded read could
reject it. `merge` is rehearsed separately by `rehearseMerge`, which read the
whole existing `--out` for its diff.

## Goals / Non-Goals

**Goals:**

- No dry-run read of `--file` or `--out` exceeds `--max-policy-bytes` plus
  one byte, the same bound a real run's read has.
- A dry run fails exactly where, and with the same error as, a real run.

**Non-Goals:**

- Bounding `.tsacl-state.json` (tool-written, not a policy) or `--roster`.
- Bounding a policy fetched from the control plane.

## Decisions

### A sparse stand-in for an oversize `--file`

Routing the copy through the limited reader alone would change behavior:
`init` and `pull` without `--force` never read `--file`, they refuse to
overwrite it, and `pull --force` replaces it unread and succeeds. A dry run
that failed with `config_too_large` for them would no longer rehearse the
real run.

So an oversize file is represented in the private directory by an empty file
truncated to limit + 1 bytes. It is sparse, so it costs no disk and is never
read in full. A command that reads it reads limit + 1 bytes and fails with
`config_too_large`, and `rewritePath` restores the real path in the error. A
command that only checks for the file still finds one.

Alternative considered: checking each command's needs up front. Rejected,
because it duplicates every command's read logic in the wrapper and drifts
when a command changes.

### Read the copy back under the limit

The copy is still read back whenever the command left an envelope without a
diff, as before, but now under the limit. Skipping the read after a failure
was considered and rejected: `pull` writes the policy before it records the
state file, so a failure between the two leaves a changed copy whose diff the
envelope should still show. The bounded read already removes the cost.

### Omit the diff rather than read past the limit

When the current content (or, after `pull --force`, the rehearsed content)
is over the limit and the command succeeds, there is no bounded way to show
the diff the dry-run requirement promises. The envelope keeps `dry_run: true`
and an empty `diff`, and `message` gains a note naming the file and the
limit, and says whether the current file or the rehearsed result is the side
over the limit. Reading the file in full only for the diff would defeat the
bound in the one mode meant to be safe.

The same rule applies to `merge`. Each input is bounded, but the merged
document can still exceed the limit; its diff is omitted the same way, so a
dry run never reports a diff with a side larger than `--max-policy-bytes`.

## Risks / Trade-offs

- [Allocation tests are noisy in a parallel package] → the regression tests
  measure `TotalAlloc` in a child test process that runs only the dry run,
  so other tests' large policies cannot break the budget.
- [A consumer expects a diff on every successful dry run] → it already
  could not rely on one: an unchanged file gives an empty diff. The
  `message` names the reason, and raising `--max-policy-bytes` restores the
  diff.
