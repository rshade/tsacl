# Service auto-approvers

## Why

Issue #97 requires hand edits to manage service auto-approvers.
The CLI already provides idempotent edits for routes and exit nodes.

## What Changes

- Accept a named service or the literal wildcard on add and remove.
- Preserve neighboring entries and prune emptied containers.

## Capabilities

### Modified Capabilities

- `edit` gains service auto-approver targets.

## Impact

The CLI and internal HuJSON editor change. The public Go API stays unchanged.
