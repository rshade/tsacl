# Tasks: add-ipset-internet-member

## 1. Grammar

- [x] 1.1 Add `IPSetMemberAutogroup` and accept `autogroup:internet`, bare and
      under `add`/`remove`, in `ParseIPSetMember`
- [x] 1.2 Reject every other `autogroup:` target with an error that names
      `autogroup:internet`
- [x] 1.3 Flip the parser test that pinned the rejection; add the operation and
      other-autogroup cases

## 2. Materialization

- [x] 2.1 Derive the public address space from the existing non-public prefix
      lists, IPv4-mapped IPv6 included
- [x] 2.2 Contribute it for an `autogroup:internet` member in `ResolveIPSet`
- [x] 2.3 Test that the space agrees with `publicPrefix` address by address
- [x] 2.4 Flip the resolver test that pinned the error; add the
      add-then-remove case

## 3. Docs

- [x] 3.1 Name the member in `docs/public-api.md`'s grammar and
      materialization sections
