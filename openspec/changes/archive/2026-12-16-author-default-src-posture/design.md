# Design

## Context

The evaluator and lint already read the field. The existing posture
commands edit definitions, while grants can supply their own references.

## Goals / Non-Goals

Provide repeatable local edits without changing grant flags, definition
management, evaluation or the public library API.

## Decisions

- Register a nested Cobra group and both command paths in discovery.
  Use the existing mutation result and file handling conventions.
- Normalize the entire input before editing. Issue #98 explicitly requests
  bare names, so document the difference from grant flag validation.
- Replace the list in argument order so one invocation declares the desired
  state. Compare normalized input with stored values before writing.
- For removal, retain surviving array elements in order to keep comments
  with their references. Finish with PatchPruneEmpty to protect commented containers.

## Risks / Trade-offs

Clearing defaults can broaden access. Explain the no-argument form in help
and verify that explicit rule postures survive. Exercise comment preservation
and repeated edits with byte comparisons.
