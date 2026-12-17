# Tasks: add-ipset-internet-member

## 1. Authoring and verdicts

- [x] 1.1 Command test: `ipset add` writes `add autogroup:internet` and
      `remove 8.8.8.0/24`, repeats as `no_changes`, lints clean, and `check`
      reports `8.8.8.8:443` and `10.0.0.1:443` not reachable and
      `1.1.1.1:443` reachable
- [x] 1.2 Command test: `ipset add --member "add autogroup:member"` is refused
      naming `autogroup:internet`

## 2. Lint

- [x] 2.1 Lint test: no `ipset-member-invalid` for `autogroup:internet`, one
      for `autogroup:member`
- [x] 2.2 Name the form in the catalog description and the remediation

## 3. Discoverability

- [x] 3.1 Name the form in `--member` help and the `ipset add` catalog entry;
      regenerate the `--schema` goldens and inspect them
- [x] 3.2 Name the form in the README's `ipset add` paragraph
