# tsacl Context & Boundaries

## Core Architectural Identity

`tsacl` authors and checks a Tailscale policy file. It makes typed,
comment-preserving edits to HuJSON, deep-merges commented sources into one
strict-JSON policy, and runs native assertions, ad hoc reachability checks, and
static lints locally. Its only network work is the policy-file API: `validate`,
`plan`, `pull`, and `upload`. It is the policy half of a family of tools, and
the library half of it is shared.

| Product | Role |
| --- | --- |
| `cmd/tsacl` | The CLI, the only shipped binary |
| `pkg/policycore/...` | Typed policy library (`addrspace`, `cliflags`, `errcode`, `hujsonedit`, `posture`, `sanitize`), imported by sibling tools |
| `pkg/ipcalc` | Policy-agnostic subnet arithmetic, no state |
| `internal/...` | The CLI's private packages |

Downstream consumers import `pkg/` through tagged releases: `tsipam` (address
planning) and the `tailscale-utils` tools (`tailnet-audit`, `tailnet-flow`,
`tailscale-doctor`). A fix those tools need in policy parsing, sanitization, or
CIDR arithmetic lands here first and reaches them in a release.

Planning for this module lived in the `tailscale-utils` monorepo until the
2026-11 extraction. Open work moved here; the history stays there.

## Technical Boundaries ("Hard No's")

Crossing one of these is a bug, not a trade-off.

- **Static analysis never needs the live device inventory.** `lint`, `test`,
  and `check` answer from the policy file alone. A finding that needs live
  devices (a tag carried by real nodes but matched by no grant, a posture no
  device can satisfy) belongs to `tailnet-audit`. When the file cannot decide a
  question, the verdict is indeterminate (exit `10`), never a guessed pass or
  fail.
- **No upload without the operator's approval and a fresh ETag.** `upload`
  replaces the whole deployed policy. It defaults `If-Match` to the ETag last
  seen by `plan`, `pull`, or a successful upload, and a JSON-mode upload needs
  `--yes`. Taking over remote edits needs the explicit
  `--accept-remote-changes`. Nothing weakens these guards.
- **No daemon.** Every command exits when done. `test --watch` polls a local
  file in the foreground, and the MCP server speaks only over its client's
  stdio.
- **Compatibility contracts change only on purpose.** Commands, flags, exit
  codes, stdout output, and the JSON envelope are contracts, and so are the
  exported APIs of `pkg/`. A change to one goes through OpenSpec. A breaking
  change is `feat!`, and a deliberate break to `pkg/` also needs the
  `breaking-change-approved` label.
- **Output channels are never mixed.** Results go to stdout; logs and
  diagnostics go to stderr. JSON and NDJSON stay parse-clean.
- **Authored text is never deleted with its last entry.** A `remove` prunes a
  container it emptied only when the container carries no comment, so
  add-then-remove restores the original file. `grant remove` keeps
  `"grants": []`, because a policy with neither `acls` nor `grants` is
  allow-all.
- **Live verification is opt-in and read-only.** Tests that call a real
  tailnet carry the `live_verify` build tag and need `TSACL_LIVE=1`. They only
  read or validate, never save, and ordinary CI only compiles them.
- **No real identities in the repo.** Fixtures use `example.com` and
  `example.ts.net`. CI's gitleaks rule rejects any other MagicDNS name.
- **`policycore` stays light.** Library code imports only ax-go's isolated
  `contract` and `config` packages, never the root `ax` facade and its
  telemetry and MCP dependency tree.

## Data Source of Truth

| Data | Source | Owner |
| --- | --- | --- |
| Declared policy | The `--file` HuJSON (or the merged output of `merge`) | The operator |
| Deployed policy and its ETag | Tailscale policy-file API, read by `pull` and `plan` | The tailnet |
| Validation and the plan diff | The control plane's validate and plan endpoints | The tailnet |
| Lint and reachability verdicts | The local file only, evaluated by `internal/aclpolicy` and `pkg/policycore` | `tsacl` |

## Interaction Model

- **Inbound:** the `tsacl` CLI, run by an operator or an agent, with
  `TAILSCALE_API_KEY` or an OAuth client for the API commands. An MCP client
  reaches the same command tree over stdio. Go modules import `pkg/`.
- **Outbound:** the Tailscale policy-file API (`validate`, `plan`, `pull`,
  `upload`, `lint --online-validation`); reads and writes of local policy files;
  stdout and stderr per
  [`docs/reference/ax-conventions.md`](docs/reference/ax-conventions.md).

## Verification

Ask these of any proposed feature:

1. Does it need live device state? If so, it belongs in `tailnet-audit`.
2. Does it write to the tailnet in a way the ETag guard and the approval gate do
   not cover? If so, it violates a hard no.
3. Does it change a command, flag, exit code, output, or an exported `pkg/` API?
   If so, it needs an OpenSpec change first.
4. Does a sibling tool need it? If so, put it in `pkg/` and ship it in a tagged
   release, so the consumer adopts it instead of copying it.

## Roadmap Sync Behavior

This project opts into the `/roadmap` Promotion Gate.

- `target_focus_depth: 4`
- `composition_required: []`
- `procrastination_threshold_days: 7`
- `epic_promotion: manual`
- `noise_labels: agentic-workflows, nightly-failure, dependencies`

Four slots, set 2026-12-16 when the board was bootstrapped. The open backlog is
small and splits into independent tracks (a CLI bug, release distribution, and
two `pkg/` changes that sibling repositories wait on), so ranking them against a
single slot would answer a question nobody is asking. Four is still a ceiling.

`epic_promotion` is `manual` because the one epic, #17, tracks an alpha feature
whose remaining children wait on live API access, not on a parent closing.

The Renovate Dependency Dashboard (#4) carries `roadmap/exclude`.
