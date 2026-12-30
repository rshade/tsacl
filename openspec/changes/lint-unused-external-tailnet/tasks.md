# Tasks

## 1. Unused external tailnet finding

- [x] 1.1 Add `internal/aclpolicy` tests that fail before the check exists.
  Cover an alias nothing names, a grant `group://` and a grant `tag://`
  that suppress it, an SSH recorder `tag://partner/recorder` that
  suppresses it, an allow-list with no cross-tailnet selector, a
  `group://partner` value that does not parse, a second declared alias
  that stays unused while the first is named, and a `hosts` entry `partner`
  that stays `unused-host` when the only selector is `group://partner/eng`.
  Assert the aliases reported `unused-external-tailnet` are exactly the
  declared aliases for which `ExternalTailnetReferences` is empty. Run
  the new tests and confirm they fail.
- [x] 1.2 Add `LintUnusedExternalTailnet` (`unused-external-tailnet`,
  info) to `LintCatalog` immediately after `unused-posture`, with the
  description `an externalTailnets alias is defined but no cross-tailnet
  selector names it`. In `lintUnusedDefinitions`, range
  `slices.Sorted(maps.Keys(policy.ExternalTailnets))` and emit one
  finding when `ExternalTailnetReferences` is empty. Do not insert the
  alias into the map `collectReferences` returns. Use the unused-definition
  finding shape from design.md, with a trace about `group://` and `tag://`
  selectors rather than the generic unused-definition trace. Re-run the
  tests from 1.1, plus a catalog assertion that the id is present at info,
  and confirm they pass.

## 2. Schema and docs

- [x] 2.1 Regenerate the lint catalog golden with
  `go test ./cmd/tsacl -update -run 'TestSchemaSurvivesCobraConversion|TestAxSchemaGoldens'`.
  Read the diff. Keep `cmd/tsacl/testdata/schema.golden.json` only when
  the new `lint_findings` object is this check at info. Leave the ax
  schema goldens unchanged unless the diff shows a real command-surface
  change, which this work does not intend.
- [x] 2.2 Add a README lint-table row for `unused-external-tailnet` at
  info, after the `unused-posture` row, stating that an `externalTailnets`
  alias is defined but no `group://` or `tag://` selector names it. Add
  one clause to the declarative node-sharing row in
  `docs/reference/feature-support.md` that an alias no selector names is
  that info finding. Verify the row matches the catalog description and
  that `markdownlint` reports no issues on the two files.

- [x] 2.3 Add a failing `cmd/tsacl` test that lint's sanitized alias equals
  the `external-tailnet list` placeholder at identity and strict, for a named
  and an all-digit alias, that a same-named host keeps its placeholder, and
  that an alias named `external` leaves the prose intact. Then rebuild this
  finding from an `alias` pseudonym and confirm they pass.

## 3. Checks

- [x] 3.1 Run `openspec validate lint-unused-external-tailnet --strict`
  and confirm it passes.
- [x] 3.2 Run `go test ./internal/aclpolicy ./cmd/tsacl` and
  `golangci-lint run ./internal/aclpolicy/... ./cmd/tsacl/...`. If a lint
  report golden changes, read it and keep the change only when that
  fixture declares an alias nothing names.

## Workflow follow-up

- Archive `lint-unused-external-tailnet` after the PR merges. Do not
  archive it before then.
