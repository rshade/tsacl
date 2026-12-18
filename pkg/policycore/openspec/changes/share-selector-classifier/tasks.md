# Tasks

## 1. Classifier

- [x] 1.1 Add the `Kind…` constants, `ClassifySelector`, and
  `Sanitizer.Selector` to `sanitize`; verify a table test over every row of the
  design's kind table and the spec's scenarios
- [x] 1.2 Verify `Selector` returns byte-identical output to `Value` for
  identity kinds at `off`, `identity`, and `strict`

## 2. tsacl

- [x] 2.1 Reduce `tsacl`'s selector switch to `Selector`, keeping bracket and
  port parsing, and have the port guard read `ClassifySelector`; verify the
  existing sanitizer tests and an `svc:` strict placeholder that begins `svc-`
- [x] 2.2 Spell `login` and `hostname` field registrations with the shared
  constants

## 3. Documentation

- [x] 3.1 Describe `ClassifySelector`, `Selector`, and the kind table in
  `docs/public-api.md`
