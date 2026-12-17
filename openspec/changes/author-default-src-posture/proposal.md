# Author default source postures

## Why

Issue #98 requires hand-editing HuJSON to configure the default posture
for rules that omit their own source posture. This makes policy probes
harder to reproduce with the CLI.

## What Changes

- Add `posture default set NAME [NAME ...]` to replace the default list.
- Add `posture default remove [NAME]` to remove one reference or clear all.
- Accept bare and qualified names and report unchanged edits as `no_changes`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `edit` — manage the top-level `defaultSrcPosture` list.

## Impact

Changes CLI dispatch, command discovery, local HuJSON edits, tests and
README examples. Existing evaluation, lint and library APIs stay unchanged.
