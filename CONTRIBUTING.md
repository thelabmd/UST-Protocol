<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Contributing to UST

Thanks for looking. UST is trust infrastructure, so the bar is correctness first — the checker is a TCB and the
spec has a formal model behind it. This guide is short and it is honest about the discipline.

## Two rules this protocol does not trade away

**1. A minor only ADDS.** A change that alters the meaning of anything an earlier minor already defines is a **MAJOR**. There is no third option, and the reason is not taste: an older verifier evaluating under older rules must still be **right** about what it evaluated. A minor that changed a meaning would make every deployed verifier quietly wrong rather than merely less informed.

**2. A verifier never expires.** An older verifier keeps producing correct verdicts about everything it understands. Material from a newer minor that it does not implement is reported as **NOT EVALUATED** — never as invalid, and never silently passed. Whether that reach is sufficient is the **consumer's** policy (the `--require-*` floors), not the protocol's coercion.

**Why the second rule is load-bearing for adoption.** People run old runtimes for years because upgrading means reworking a stack that works. A protocol whose adoption depends on synchronised upgrades across every consumer has chosen a property it cannot have — and a verifier that must be current in order to verify anything is a verifier that stops being run. Refusing politely is still refusing.

**And it is what makes CLOSED systems possible at all.** A consumer with no discovery surface has no way to learn that the world moved. Under a refusal design it sees only *invalid*, with nothing pointing at its own age; under this one it keeps working, keeps being honest about what it did and did not check, and can run for years without ever lying.

*Both rules hold today. A newer minor answers `INDETERMINATE(unsupported_minor)`, a different major `INDETERMINATE(unsupported_major)`; `INVALID` is reserved for its one meaning — the verifier applied ITS OWN rules and they were violated.*

## What we cannot do for ourselves

Most of this repository is checked by machinery we wrote. That machinery has been audited — by us — and the audit
found eleven defects in the gates themselves rather than in the code they guard (#110). Which is exactly why the
three things below cannot be closed from the inside, and why they are the most useful contributions available:

- **[#113](https://github.com/thelabmd/UST-Protocol/issues/113) — regrade the CI steps independently.** Every gate
  here carries a declared grade for *what decides its dispute*, and every one of those grades was written by the
  person who wrote the gate. The criterion is written down so a second grader answers the same question. **A
  disagreement is the finding**, not an error to correct: it marks a place where our model of our own instrument is
  wrong, which is the one thing the instrument cannot measure about itself.
- **[#83](https://github.com/thelabmd/UST-Protocol/issues/83) — read the formal model as an expert, and disagree.**
  The model and the code move in lockstep and each is checked against the other; neither is checked against a
  reviewer who has no stake in the design being right.
- **[#34](https://github.com/thelabmd/UST-Protocol/issues/34) — a third implementation, clean-room from the spec.**
  Two implementations already cross-verify byte-for-byte, and both were written here: a blind spot that runs through
  both is invisible to that check. A port from the spec alone — Go, Rust, anything — is the only thing that turns
  agreement into evidence. `PORTING.md` states what it must reproduce; `vectors/` is the arbiter.

If you take one, say so on the issue first — not for permission, but so two people do not spend a week on the same
disagreement.

## Ground rules

- **The conformance vectors are the canon.** `vectors/` (byte vectors + language-neutral conformance + arc vectors)
  are the cross-implementation arbiter. Any implementation — this one, a clean-room port, the `ust-light` subset —
  must pass them byte-for-byte. A behaviour that is not pinned by a vector is not a guarantee.
- **math → code → vector → test.** A change to a normative behaviour lands with its vector in the SAME commit:
  a new negative condition gets a byte vector; a resolver behaviour gets a conformance check. See `PORTING.md` for
  the value model and the vector arbiter.
- **Structural, not point-wise.** We fix a whole class, not one case (unify a duplicated path, harden the boundary,
  size to the norm) — no patches that leave the same footgun one call away.
- **A capability whose name is a VERB gets split before it is scored.** A stance — full, subset, absent — is placed
  on a NAME, so when one verb covers two operations with different access costs, any reason about the expensive
  half silently withholds the cheap one. The reason reads as true because it *is* true, only not of everything it
  covers. Measured four times in this tree: `disclosure` (produce ↔ consume) kept `blinded` off the agent surface
  for two months behind a claim about a key that mode does not use; `build-transcript` (state ↔ ceremonies) was
  declared complete on a substring; `sign` (sign ↔ assemble) had agents publishing off-surface; and five authority
  capabilities were deferred on a claim about *issuing* that was applied to *reading* — `checkpoint-chain` is one
  key-bound function against eight key-free ones. Ask of each OPERATION, never of the name: what does this one
  actually require? `tools/capability-parity.mjs` mechanises one split axis (key-taking) and pins the set that
  splits; it does not see the others, so the rule is wider than its gate.
- **Spec / model changes are issue-first.** Open an issue before a PR that touches `spec/` or the formal model:
  the model and the code move in lockstep, and a claim the model asserts but the code does not realize is a bug.

## Working locally

```bash
npm install
npm test                      # conformance + language-neutral arc contract
npm run test:byte-vectors     # the checker byte corpus + coverage manifest (regenerate == committed)
npm run test:reference-checker && npm run test:reference-checker-fuzz
```

Before you open a PR, run the **whole** gate set — the exact list is `.github/workflows/ci.yml`
(`npm test`, `test:model`, `test:vectors`, `test:spec-sync`, `test:parity`, `test:byte-vectors`, `test:cli`,
`test:lite`, `test:security`, `test:ssrf`, `test:connectors`, `test:web-signer`, drift). A local green on a subset
is not CI green. If you add a core export to `packages/ust-protocol/index.mjs`, triage it into `test:parity`
(`tools/capability-parity.mjs`) in the same commit.

After a change to the CLI help, status, diagrams or verdict guide, run
`npm run generate:artwork`. Review and stage the root and core package READMEs and
both SVG themes when they change. `npm run test:artwork` compares the
generated bytes with the Git index and the working tree without writing files. The spec
sync step runs this check first, so regeneration cannot conceal an omitted file.

## Checking the README

Start with the artifact the reader used. The [README](README.md) follows the checkout.
A workspace import uses the local packages. A tarball contains the files selected by
`npm pack`. An install without a version normally follows the registry's `latest` tag.
Record the resolved versions when reproducing a report. A passing checkout test alone
cannot tell you what another machine installed.

| Reader sees | Source | Check and limits |
| --- | --- | --- |
| Status, package badges and layout | `VERSION.spec`, workspace manifests, registry badges | `test:spec-sync` and `test:packages` cover the checkout. Compare each badge with `npm view <package> dist-tags` for a release check. |
| First observation, examples and agent instructions | [Vector corpus](vectors/conformance-vectors.json), [recipes](examples/), [agent guidance](docs/llms.txt) | `test:readme-block` executes the README and recipe examples, checks the signed sample and simulates an unavailable witness. The pinned observation still depends on live publisher and time evidence. |
| Verdict tables, tier diagram and accessible descriptions | [Evidence pairs](tools/release-checks/vectors.json), [rules S13 through S15](tools/release-checks/SPEC.md#s13-evidence-behind-a-verdict) | `test:readme-block` checks the two routes in each README, the live projection, every displayed pair, card summaries and the publisher example. The comparison uses fixed answers. Review the surrounding prose separately. |
| Time, tiers, chains and partitions | [Specification](spec/UST-1.0.md), [formal model](spec/UST-1.0-formal-model.md), core verification and tier projection | `npm test`, `test:model`, `test:vectors` and `test:examples` exercise the rules. Check the interpretation of prose and comparisons in review. |
| CLI help and diagrams in both themes | CLI binary, `tools/gen-status-svg.mjs`, `tools/gen-readme-panels.mjs`, `tools/gen-light-svgs.mjs` | `test:cli` and `test:readme-block` check behavior. `test:artwork` compares generated descriptions and SVGs with the submitted files. |
| Package commands and MCP tools | Package READMEs, workspace entry points and the server's `tools/list` reply | `test:printed` runs marked examples and compares their output. `test:readme-block` checks selectors and the MCP table against a fixed release and the workspace. Repeat with clean installs for new tags. |
| Support, stability and release scope | [Capability report](SUPPORT.md), `STABILITY`, [release history](CHANGELOG.md) and package file lists | `test:support-matrix` regenerates the report. `test:package-contents` checks the pack boundary. Review stability and audit claims against the cited history. |

The dated measurements and reasons for these checks are in [#191](https://github.com/thelabmd/UST-Protocol/issues/191).

## Pull requests

- Keep the diff focused; match the surrounding code's idiom and comment density.
- Regenerate any generated artifact (`vectors/`, `.github/*.svg`, spec registry) and commit it — the drift gates
  fail otherwise.
- A green CI is a hard requirement, not a nicety.

## Security

Do **not** open a public issue for a suspected vulnerability — see [`SECURITY.md`](SECURITY.md) (private reporting).

## Governance & license

How decisions are made: [`GOVERNANCE.md`](GOVERNANCE.md). By contributing you agree your code is under Apache-2.0
and your documentation prose under CC BY 4.0 (see [`LICENSE`](LICENSE) / [`LICENSE-SPEC`](LICENSE-SPEC)). The name
*UST* and the *UST-compatible* claim: [`TRADEMARK.md`](TRADEMARK.md).
