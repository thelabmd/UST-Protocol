<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Release check rules

These are repository checks for [#189](https://github.com/thelabmd/UST-Protocol/issues/189).
The release decision stays with the owner. The tests use fixed observations and disposable files.

## S1. Registry observations

Read the exact version and the package catalogue as structured npm responses. Accept absence only on
a structured registry `E404` consistent with the catalogue. A timeout, malformed response or disagreement
fails closed. Require a live `latest` on an existing package and check deprecation even during a hold.
For a published workspace version, compare every file in its published archive with the checkout.

## S2. Release differences

Compare each package with its own `latest`. Resolve the module and command entry points from each
manifest independently. Count direct named declarations and compare command names and entry files.
Report pending versions, held differences and incomplete coverage separately. Fail if a required
comparison cannot be performed. Never infer behavioral parity from an empty set of measured differences.

## S3. Version evidence

Use an exact core release heading. For other packages accept an exact short or full name and version in
the version cell of a numbered row, or an exact inline npm coordinate in that row. The compact `rc.N`
spelling represents `1.0.0-rc.N`. Plain versions use the entire number, including the patch component.

## S4. Partial releases

Only a verified publication with a pending line marker, a lagging maintained tag or a measured capability
gap after the core version has been published can signal a resumable difference. Before the core
is published, removing the hold while a gap exists is a hard failure. Hard errors take precedence.
The release runner may tolerate this signal only for the two designated checks with `--resume`.
A successful check never starts a release.

## Evidence

| Model | Rule | Implementation in [policy.mjs](policy.mjs) | Fixed examples in [vectors.json](vectors.json) |
| --- | --- | --- | --- |
| [M1](MODEL.md#m1-registry-observations) | S1 | `publication` | `present`, `pending`, `first`, `lookup-failed`, `conflict` |
| [M2](MODEL.md#m2-release-differences) | S2 | `compareSurface` | `held-exports`, `unheld-exports`, `command-only`, `missing-command`, `unchanged` |
| [M3](MODEL.md#m3-version-evidence) | S3 | `versionRecorded` | `ordinary-version`, `wrong-package`, `longer-version`, `inline-version` |
| [M4](MODEL.md#m4-partial-releases) | S4 | `canResume` | `resume-line`, `normal-run`, `failed-probe`, `other-step` |

[The tests](checks.test.mjs) run the examples in both directions against this table and exercise both
gate programs with a local substitute for npm. The live CI steps still read the public registry.
