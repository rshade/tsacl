# Design

## Context

`sanitize` owns pseudonym allocation. It does not know what a policy selector
is, so each tool parses selectors itself before calling `Value(kind, value)`.
The kind string matters twice: it is the placeholder's prefix, and it is part
of the HMAC input, so two tools that spell a kind differently can never
correlate the same selector.

## Goals / Non-Goals

**Goals:**

- One classification of a policy selector, with each kind spelled once.
- One call that applies it, so consumers do not re-implement the masking rule.

**Non-Goals:**

- Bracketed `[addr]:port` forms and trailing `:port` suffixes. They are
  `tsacl`'s policy grammar, not classification, and stay in `tsacl`.
- Kinds for non-selector fields, such as `path`, `etag`, or `digest`.
- Changing the HMAC construction or its `tailscale-utils/sanitize/v1` domain
  tag.

## Decisions

### Return the masking level, not a boolean

The issue sketched `(kind string, mask bool)`. Masking is level-dependent, so a
boolean cannot express it: identities (IPs, prefixes, logins, hostnames) are
masked at `identity` and `strict`, namespaced selectors only at `strict`, and
wildcards and autogroups never. `ClassifySelector` returns the lowest level
that masks the value, and `Off` for never. That is the same information with no
loss.

### A namespaced kind is named after its prefix

| Selector | Kind | Masked from |
| --- | --- | --- |
| `""` | `""` | never |
| `*` | `wildcard` | never |
| `autogroup:…` | `autogroup` | never |
| `tag:…` | `tag` | `strict` |
| `group:…` | `group` | `strict` |
| `ipset:…` | `ipset` | `strict` |
| `svc:…` | `svc` | `strict` |
| `posture:…` | `posture` | `strict` |
| IP address | `ip` | `identity` |
| CIDR prefix | `cidr` | `identity` |
| other value containing `@` | `login` | `identity` |
| anything else | `hostname` | `identity` |

The prefix test runs before the `@` test, so a SCIM group such as
`group:eng@example.com` stays a group.

`svc` replaces `tsacl`'s `service`. The alternative, keeping `service`, would
break the rule every other namespaced kind follows. `tailnet-audit` already
emits `svc`, so this choice changes one tool's output, not two.

### `Selector` canonicalizes and leaves the level checks to `Value`

`Sanitizer.Selector` registers IPs and prefixes in canonical form, which is how
`tsacl` registered them before. For identity kinds it always calls `Value`,
which already returns the value unchanged at `off`, so output with sanitization
off stays byte-identical. Namespaced kinds are registered only at `strict`.

### Export the kind constants

`Value` is first-kind-wins. A tool that registers the same literal from a
selector and from a plain field, such as a login, has to spell the kind the
same way in both places to keep the placeholder stable. Exported constants make
that the default.

## Risks / Trade-offs

- **Placeholders for `svc:` selectors in `tsacl` change**, digest included.
  Retained reports from earlier releases no longer correlate with new ones for
  those selectors. Release notes name the change.
- **`tailnet-audit` classifies unprefixed values as `address`.** Adopting the
  classifier changes those to `hostname` or `login` there. That is
  rshade/tailscale-utils#213's decision to record.
