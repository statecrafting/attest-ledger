---
id: "000-attest-ledger-bootstrap"
title: "attest-ledger bootstrap (tamper-evident record ledger)"
status: approved
created: "2026-07-13"
authors: ["attest-ledger"]
kind: tooling
implementation: pending
risk: low
summary: >
  Bootstrap spec for the attest-ledger repository: a three-crate workspace
  vending a tamper-evident record ledger (append-only, hash-linked,
  Ed25519-signed) with an independent verifier. Extracted (relicensed Apache-2.0
  by the sole copyright holder) from the Open Agentic Platform's
  crates/policy-kernel (proof_chain.rs and the pure subset of audit.rs). It
  depends on canonical-keysort-json for reproducible hashing. This spec
  establishes the workspace skeleton and seeds this repo's own spec corpus,
  which is governed by the pinned spec-spine library.
depends_on: []
establishes:
  - { kind: directory, path: "standards/spec/" }
  - { kind: file, path: "spec-spine.toml" }
  - { kind: file, path: "deny.toml" }
  - { kind: file, path: "AGENTS.md" }
  - { kind: file, path: "Makefile" }
  - { kind: file, path: ".github/CODEOWNERS" }
  - { kind: file, path: ".github/workflows/statecraft-ai-review.yml" }
  - { kind: file, path: ".github/workflows/statecraft-ci.yml" }
  - { kind: directory, path: ".statecraft/" }
  - { kind: directory, path: "scripts/statecraft/" }
  - { kind: file, path: "Cargo.toml" }
  - { kind: file, path: "crates/types/Cargo.toml" }
  - { kind: file, path: "crates/types/src/lib.rs" }
  - { kind: file, path: "crates/core/Cargo.toml" }
  - { kind: file, path: "crates/core/src/lib.rs" }
  - { kind: file, path: "crates/core/src/record_chain.rs" }
  - { kind: file, path: "crates/core/src/audit.rs" }
  - { kind: file, path: "crates/core/src/signing.rs" }
  - { kind: file, path: "crates/cli/Cargo.toml" }
  - { kind: file, path: "crates/cli/src/main.rs" }
references:
  - { unit: { kind: file, path: "README.md" }, role: context }
  - { unit: { kind: file, path: "NOTICE" }, role: context }
---

# 000: attest-ledger bootstrap

## 1. Purpose

attest-ledger is the run-time tamper-evidence primitive of the `statecrafting`
reusable-primitive family. It guarantees that a sequence of records is
append-only and hash-linked, so any edit, deletion, reorder, or splice is
detectable, and that the chain is pinned to a signing key an external verifier
can trust without trusting the producer.

It is the run-time counterpart to a build-time registry: the same discipline
(typed, hash-verified, append-only) applied to records emitted while a system
runs rather than facts frozen at build time. A consumer's decision, provenance,
or message-send record is one `LedgerRecord`; the ledger core never inspects the
payload, only chains and verifies it.

This bootstrap spec exists so the repository has a governed seed: the workspace
compiles, this corpus is non-empty, and spec-spine can dogfood it.

## 2. Scope

In scope, established here:

- The **record chain**: `RecordChain` (append-only in-memory writer),
  `compute_record_hash`, `verify_chain`, `verify_chain_with_anchor`, and the
  signed `ChainAnchor` with Ed25519 `sign_anchor` / `verify_anchor`.
- The **audit-segment chain**: the storage-agnostic `AuditChain` builder,
  segment-head construction, and `verify_audit_chain` with cross-segment
  continuity.
- The **verifier CLI** `attest-ledger` (`verify`, `verify-audit`).
- The **determinism gate**: byte-stable record hashes across payload key order,
  plus a golden-value test pinning a fixed hash for fixed inputs.

Out of scope:

- **Persistence.** The core produces and verifies records; it owns no storage.
  The rotating file writer OAP uses is a persistence choice and is not extracted.
- **The OAP-specific proof-record fields.** `policy_bundle_hash`, `rule_ids`,
  `decision`, and `privilege_level` are not part of the envelope; they move into
  the opaque `payload` of consumers that want them.
- **Hashing internals beyond canonicalization**, which are owned by
  `canonical-keysort-json` (the leaf dependency).

## 3. Provenance

Extracted from OAP `crates/policy-kernel` (`proof_chain.rs` and the pure subset
of `audit.rs`, AGPL-3.0-or-later there), relicensed Apache-2.0 by the sole
copyright holder. The signing key resolution was generalized (OAP's
`OAP_SIGNING_KEY` becomes `ATTEST_LEDGER_SIGNING_KEY`), the OAP-specific record
fields moved into the opaque payload, and the file writer / rotation dropped in
favor of a storage-agnostic in-memory builder. The interim extraction record is
`chancery/docs/preliminary/00-extraction-overview.md` and `01-attest-ledger.md`;
a forthcoming OAP extraction spec formalizes the vend.

## 4. Established units

- `Cargo.toml`: the workspace manifest (three members, Apache-2.0, edition 2024,
  forbid-unsafe), pinning the crypto stack to OAP's versions so the extracted
  proof-chain code compiles identically.
- `crates/types`: `LedgerRecord`, `ChainAnchor`, `GenesisAttestation(Kind)`,
  `VerifyError`, `AuditVerifyError`.
- `crates/core`: hashing, the record chain, anchor signing, and the audit chain,
  each with its verifier.
- `crates/cli`: the `attest-ledger` verifier binary.

## 5. Notes on the generalization

OAP's `verify_proof_chain(records, expected_bundle_hash)` required an external
bundle hash. The generic `verify_chain(records)` checks internal integrity only
(hashes + links); the external trust root is checked by
`verify_chain_with_anchor(anchor, records)`, which verifies the anchor signature
first and then that the genesis record binds the anchor. OAP's
`NF004_MAX_BYTES_EXCLUDING_CONTEXT` per-record budget is a domain policy, not a
ledger-integrity property, so it is offered as an opt-in helper
(`record_payload_bytes` against `DEFAULT_MAX_RECORD_BYTES`) rather than enforced
by the verifier.

## Owner ratification

2026-10-02: Ratified under the owner's explicit fleet-upgrade instruction.
Implementation lifecycle is unchanged by this approval.

## Managed governance enrollment (2026-10-02)

The owner requested enrollment on spec-spine =0.28.0 and the Statecraft
github-actions-rust profile revision 13. The adopted pin remains the single
version authority. The managed profile installs .bin/spec-spine, preserves
signed commits, checks every commit, enforces source coverage and ratified
path ownership, and requires owner review for authority changes.

The constitution template uses section authority claims for amendments, matching
the managed constitution. The `amends` relationship continues to target spec ids.

The authored constitution retains corpus principles I through V and the
amendment contract. Template authoring instructions are not part of the live
constitution. This enrollment adds no unratified product principles.

## Managed governance refresh (2026-10-02)

The owner approved Statecraft profile revision 14 and fleet convergence after
the revision-13 enrollment. This amendment adopts revision 14 with the
existing exact spec-spine =0.28.0 pin and preserves the actual Rust code
checks, all current governance parameters, and protected owner review.
The revision-13 enrollment above remains the historical adoption record.
The managed installer remains at .bin/spec-spine.
The corrected constitution template is an authored customization. Its
per-path managed-to-user ownership transfer is recorded by the Statecraft
CLI with owner-delegated consent; its bytes are preserved, and init apply
never silently overwrites that corrected amendment guidance.

## Managed governance refresh (2026-10-25)

The owner directed the Statecraft profile revision 20 and spec-spine 0.31.0
fleet rollout. This amendment adopts revision 20, rendered by statecraft-cli
`21ee6bc`, and moves the exact spec-spine pin to =0.31.0 in the same change,
because revision 20 withholds the whole profile while the pin does not admit
its linked producer (spec-spine-core 0.31.0). It adds a required preflight
job, job-level concurrency, failure summaries, the AI review stall watchdog
and the rendered remote desired-state document. It preserves the actual Rust
code checks, all current governance parameters, and protected owner review.
The revision-14 refresh above remains the historical record. The
user-transferred constitution template stays preserved.

## Managed governance refresh (2026-10-28)

Before the revision-20 refresh above merged, the owner moved the rollout to
Statecraft profile revision 21 (renderer identity 29183723d833, plan
bcd368c9de2a2107a0074a645022ae5d0fcb434c692858e9cc6ac86fc2fd9c7f), rendered
by statecraft-cli `167a02f3ce69472c029bdd64d0bcd04421e3df75`. This amendment
adopts revision 21 in the same change; the linked producer is still
spec-spine-core 0.31.0, so the exact =0.31.0 pin is unchanged. Revision 21
additionally publishes each AI review verdict as a `statecraft-ai-review`
check run. All governance parameters, the actual Rust code checks, protected
owner review, the adopted spec-spine.toml and the user-transferred
constitution template are preserved.

## Revision 29 prerequisites: spec-spine 0.32.0 and deny.toml (2026-11-26)

The owner directed on 2026-11-26 that every Statecraft-governed repository
adopt Statecraft profile revision 29, rendered by statecraft-cli
`68832a2a97b9b53151a1f2e365a13ef65a5a6d39`, which links spec-spine-core
0.32.0. Its plan withholds the whole profile here for two unmet
prerequisites: the exact `=0.31.0` pin does not admit the linked producer,
and revision 22 requires a committed `deny.toml`, which Statecraft never
writes. Revision 22's policy-isolation guard refuses either beside other
paths, so this amendment lands them first and alone; the render follows.
The pin moves to `=0.32.0`. `deny.toml` denies yanked crates, unknown
registries and git sources, and wildcard registry requirements (a path dependency is exempt, `allow-wildcard-paths`), and allows the
licenses the dependency graph uses (Apache-2.0, BSD-3-Clause, MIT and
Unicode-3.0); the lockfile passes it. This spec claims it, and it joins the
hashed inputs. No managed file changes.

## Statecraft profile revision 49 (2026-12-25)

This entry adopts `github-actions-rust` revision 49, from revision 21, rendered
by the released statecraft-cli 0.3.0 with `env upgrade` and not by hand
(renderer identity `041f78eff1cd5794d5bdc76c38729de217c49cee2599f75d19d9070392a6c7bb`,
plan `setup-upgrade:d8cb2df5536259b37d33a1f2fb1ef16cc16b75b14ed8bfcd93b8a86f112e209a`).
Under it the judging jobs take their tools and the tools' configuration from
the base commit or from a verified release, install the pinned spec-spine from
its attested release without a cache, and give their verdicts before anything
of the change runs. A waiver that covers more than dependency manifests and
lock files asks for the owner. `governance.owner_signers` is recorded, which
every revision since 37 requires: a reserved act is then the owner's signature
over the pull request's head, beside the environment approval.
The exact pin in `spec-spine.toml` stays `=0.32.0`, and the
environment record, which still named 0.31.0, now agrees with it. Four required
jobs are new here, all from revision 22: `supply-chain`, `workflow-lint`,
`sg-scan` and `secret-scan`. The policy also records the later revisions'
parameters at their defaults (`freeDisk` false, `runner` `ubuntu-latest`,
`supplyChain` `cargo`). The AI review now leaves out
`.derived/`, where this repository keeps its compiled files, and no longer
`.statecraft/derived/`, which it does not have. Apart from `governance.owner_signers`, no parameter this
repository declared changes, every job it required stays required, and no product
behavior changes.

The profile's `workflow-lint` job, new here, reads every workflow, so the ones
this repository wrote (`ci.yml` and `release.yml`) change with it: each action is pinned to the
commit its tag names today, the checkout leaves no credentials behind, and the
token starts read-only. What a release publishes, and how, is unchanged.

## spec-spine 0.33.0 ahead of profile revision 51 (2026-12-26)

The released statecraft-cli 0.4.0 registers `github-actions-rust` revision 51
and links spec-spine-core 0.33.0. Its `env upgrade` withholds the whole profile
while the exact pin differs from that, and the policy-isolation guard refuses
`spec-spine.toml` beside other paths. So the pin moves to `=0.33.0` first and
alone, with this entry and the regenerated records, and the profile upgrade
follows. No managed file changes, and `check` and `lint` pass
under 0.33.0 with no corpus edit.

## Statecraft profile revision 51 (2026-12-26)

This entry adopts `github-actions-rust` revision 51, from revision 49, rendered
by the released statecraft-cli 0.4.0 with `env upgrade` and not by hand
(renderer identity `832b33119b0193d584c5188042b8fa203e8303e9aee2353ce95b60fe66b5b723`,
plan `setup-upgrade:4b04953e97ceb7e11e9f011447261623505af347d2f3ccf9f76d1b2bc2143263`),
over the 0.33.0 pin above. Revision 50 also admits an owner's signature over the
content of a change (statecraft-cli spec 169), so a rebase that keeps the change
keeps the signature; a signature over one head stays valid. Revision 51 adds
`review.bump_labels` (statecraft-cli spec 196), which this repository does not
declare. No recorded parameter changes, every required job stays required, none
is added, and no product behavior changes.
