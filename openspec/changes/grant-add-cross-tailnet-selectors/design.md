# Design

## Context

See proposal.md for why. `resolveGrantAdd` checks posture shape and
otherwise copies `--src` and `--dst` through. `ParseExternalSelector`
and `LooksLikeExternalSelector` already define the grammar.
`GrantSemanticKey` sorts selector lists and JSON-encodes the grant.
Lint already reports `external-tailnet-alias-unknown` and
`external-tailnet-incoming-disabled`.

## Goals / Non-Goals

**Goals:**

- Fail `grant add` before a write when a `group://` or `tag://` value
  does not parse.
- Persist a parsed value exactly as written.
- Show, with tests, that list order does not create a second grant and
  that a different alias or name does.

**Non-Goals:**

- New flags, a usage-line change, or a schema golden update.
- Changes to `GrantSemanticKey`, the matcher, or either lint rule.
- Rejecting an undeclared alias or a closed `allowIncomingConnections`
  flag at authoring time.
- Stripping a port off a grant destination. Grant ports live in `ip`.

## Decisions

- Run the check inside `resolveGrantAdd`, next to the posture loop, and
  wrap the parser error in `usageError` so the exit is 2. The check
  needs no policy load. Call `LooksLikeExternalSelector` first and
  `ParseExternalSelector` only for those values. Every other `--src`
  and `--dst` string stays opaque, including `group:eng` and `tag:web`.
- Do not add a helper in `internal/aclpolicy`. The command is the only
  caller, and the parser errors already name the selector.
- Do not rewrite case, prefixes, or surrounding text. Identity stays
  the written string plus the existing sort in `GrantSemanticKey`.
- Unknown aliases and closed incoming flags stay on the lint path.
  `ValidatePostureReference` documents the same split for postures:
  authoring checks shape, lint checks that the name exists. An
  alternative was to reject a missing alias in `grant add`, the way
  `ipset add` rejects a missing `host:`. That would make cross-tailnet
  grants stricter than local `group:` and `tag:` grants, and it would
  duplicate `external-tailnet-alias-unknown`. The issue allows either
  check. This design keeps one authoring rule.
- Compare the written HuJSON to a golden under `cmd/tsacl/testdata/`,
  using the comment-preserving pattern in
  `TestExternalTailnetAddPreservesCommentAndRepeats`. Put the
  idempotency cases in `cmd/tsacl` tests and a direct
  `GrantSemanticKey` case in `internal/aclpolicy` so the key and the
  command cannot drift.

## Risks / Trade-offs

- [A file can contain a grant lint will error on] → The success message
  does not claim the alias exists. The lint rule is unchanged and
  remains the gate before upload.
- [`group://alias/name:443` parses, with `name:443` as the name] →
  Lint classifies that whole string as one external selector today.
  `grant add` uses the same parser, so the two commands agree. A port
  belongs in `--ip`.
- [Previously accepted malformed prefixes now exit 2] → Only a new
  `grant add` of a bad prefix fails. Files that already hold one are
  left as they are. There is nothing to migrate.

## Migration Plan

None. Rollback is reverting the validation in `resolveGrantAdd`.

## Open Questions

None.
