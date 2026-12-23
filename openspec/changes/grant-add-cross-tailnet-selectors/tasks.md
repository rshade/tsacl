# Tasks

## 1. Authoring validation

- [x] 1.1 In `resolveGrantAdd`, reject each `--src` and `--dst` that
  `LooksLikeExternalSelector` accepts and `ParseExternalSelector`
  refuses, wrapped as `usageError`. Verify
  `grant add --src group://partner --dst tag:web --ip tcp:443`
  exits 2, names `group://partner`, and leaves the file unchanged, and
  that `--src group:eng --dst tag:web` still writes the grant.
- [x] 1.2 Persist a parsed selector unchanged, including an alias absent
  from `externalTailnets` and an alias whose `allowIncomingConnections`
  is not true. Verify both with command tests. Add
  `cmd/tsacl/testdata/grant_add_cross_tailnet.golden.hujson` and compare
  it the way `TestExternalTailnetAddPreservesCommentAndRepeats` does, so
  a pre-existing comment survives byte for byte. Update the node-sharing
  row in `docs/reference/feature-support.md` and run markdownlint on
  that file.

## 2. Grant identity

- [x] 2.1 Add a `GrantSemanticKey` test where the same `group://` and
  `tag://` selectors in opposite order share a key, and
  `group://partner/ops` differs from `group://partner/eng`. Add a
  command test that the reordered `grant add` reports `no_changes` and
  the different name appends a second grant.

## 3. Integration

- [x] 3.1 Run `openspec validate grant-add-cross-tailnet-selectors --strict`
  and `mise run test lint cross`. Inspect any golden the tests rewrite.

## Workflow follow-up

- Archive `grant-add-cross-tailnet-selectors` after the pull request
  merges. Leave the change in place until then.
