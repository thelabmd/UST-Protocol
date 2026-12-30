<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Release check rules

These are repository checks for [#189](https://github.com/thelabmd/UST-Protocol/issues/189).
The release decision stays with the owner. The tests use fixed observations and disposable files.

## S1. Registry observations

Read the exact version and the package catalogue as structured npm responses. Accept absence only on
a structured registry `E404` consistent with the catalogue. A timeout, malformed response or disagreement
fails closed. Require a live `latest` on an existing package and check deprecation even during a hold.
Two consistent `E404` responses give the observation `first`. Apply S16 to that observation too.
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

## S5. One decision per line

Starting with rc.73, keep one **Delivery** entry under the current core heading in
[CHANGELOG.md](../../CHANGELOG.md#release-policy). Keep the entry when the heading loses its
`— unpublished` marker. Earlier lines need no retrospective entries. A new round that changes only
the root lockfile (#188) leaves the entry alone.

* Write `**Delivery** pending · [#N](URL)` with a link to the issue or a comment in
  `thelabmd/UST-Protocol`. Reuse the current discussion where it fits. The label and URL must agree.
* List the exact versions intended for publication under `- **Targets**` as inline npm coordinates
  separated by ` · `. Keep the list through an interruption, including versions already sent.
* For `deferred`, supply `- **Impact**`, `- **Reason**` and `- **Review**` on consecutive lines.
  The same group can accompany `pending`. Use a calendar date (`YYYY-MM-DD`, UTC) or `after`
  followed by a named event. A due date is visible in the check. People evaluate named events.
* Once delivery is verified, use `verified`, link the evidence comment in the same issue and retain
  the targets. Keep the decision history in that issue. An outstanding entry on another line blocks
  moving on.

## S6. Delivery evidence

The [binding check](../pending-binding-gate.mjs) refreshes the GitHub observations in CI and the
Release preflight. Retry a request once if it times out before a response arrives. A second timeout,
an HTTP error, a pull request or an unreadable response fails the refresh without replacing the snapshot.
The [npm check](../npm-drift-check.mjs)
uses that snapshot and its own registry observations. A standalone run uses the last saved snapshot.
Require an open issue throughout a pending, deferred, partial or evidence-gathering state.

After publication, compare every exact version, archive and maintained tag. In the linked comment,
record how provenance and a fresh consumer installation were checked. Include two result lines using
the coordinate format in S5. `**npm provenance verified**` lists the versions published for this line.
`**Clean install verified**` lists all workspace versions installed together from the registry.
The check resolves the comment by its permalink, requires the laboratory account and compares both
sets exactly. These are reported results. CI independently checks the registry and archive contents.
It does not repeat the provenance audit or consumer installation.

An invalid record, missing evidence for a claim of verification or a closed outstanding issue is a
hard failure, even in recovery. A stale tag or a stale core heading retains the S4 recovery rules
while the delivery entry remains open. A dry run changes no entry.

## S7. Workspace dependency records

Derive sibling names from the root workspace list and each package manifest. For the root and
every workspace compare `dependencies`, `devDependencies`, `optionalDependencies` and
`peerDependencies` with the corresponding entry in the root lock. For each sibling present on
either side require the same field and exact range text. Report the consumer, field, sibling
and discrepancy. A move between fields is one removal and one addition. Keep version, link
and orphan checks independent. This check never rewrites the lock or selects third-party versions.

## S8. Publication and retries

The release job supplies `--job`, its temporary directory and the run identity (ID, number,
attempt, revision). With that prefix, `--history` collects previous attempts. Omit further arguments to prepare
the ordered plan. `--submit <directory>` handles one workspace and
`--verify` checks the complete result. Without that prefix the only permitted operation is
`--dry-run`. It packs and checks all workspaces locally with npm lifecycle scripts disabled.
Reject obsolete, unknown, repeated and conflicting arguments before starting any command.

Before writing, observe the full line using S1. Skip only an exact version already at `latest`.
Refuse to move a newer tag backwards. An existing version whose tag lags blocks further writes
with status 75. Report incomplete or inconsistent observations as errors. Never edit tags.

Publish missing versions in dependency order with an explicit `--tag latest`. Read each new
version and its maintained tag back before proceeding. Allow bounded propagation time, without
repeating a write. Recheck the entire line at the end, including skipped packages. S16 and S17
govern a restart. The delivery report still requires S6.

## S9. Review instructions and measurements

Bind each command block in sections 3 and 4 of `docs/AUDIT.md` to its labelled source.
The checkout path records the Git revision, installs the lock and runs the conformance,
parity, live MCP and audit checks there. The stdio example must launch the MCP workspace
binary. The separate archive path packs the core, MCP and web signer by manifest name
on `latest` with lifecycle scripts disabled. Record the results of that invocation.

Keep the current measurements in section 9. Count distinct names from `listTools()` and
reject duplicate names. Each measured occurrence must have exactly one rule. Reject a
missing or ambiguous claim and an unrecognised instruction even in `--write` mode.
Rewrite only the matched quantities in section 9 after validating the sources.

The optional MCP update notice reads only `latest` for its own scoped package. Recommend
that same package pinned to the observed version only when it is newer. Remain silent on opt-out,
unsupported versions and failed observations.

## S10. Reader package selection

Check installation commands in the root, extension, workspace and recipe guides, the agent
instructions and the MCP client configuration. For each workspace package use the bare
manifest name or that name followed by `@latest`. Require the MCP client to start the same
command shown in the shell examples. Preserve historical pins and release measurements.
Compare the published baseline and the checkout by tool name using `tools/list`.

## S11. Reproducing a printed result

Read the example and its expected lines from the Markdown. Run the program at the documented
root with no inherited credentials. Compare stdout after removing trailing line endings with
the printed sequence and a separate expected sequence. Reject missing output or a failed run.
For `ust verify --offline`, check exit 0 for `VALID:LIGHT`, 1 for `INVALID` and 2 for
`INDETERMINATE` using the signed vector, its one-value mutation and the unresolved name.

Check a missing witness, a caller assertion alone and its explicit acceptance separately.
Keep `independently_verified: false` visible on the override. Check the two axes of TOP
independently. The offline checks do not certify the ongoing availability of any publisher.

## S12. Submitted artwork

Run the status and panel generators in check mode before deriving the light variants.
For each expected output, including README image descriptions, compare the expected bytes
with both the Git index and disk. Reject an absent or stale copy even if the other copy
is correct. Run the comparison before any rewriting command in the spec sync step.
Only the explicit generation path may write the artwork.

## S13. Evidence behind a verdict

Record the answers for every identity and time pair in `verdictCases` in the independent
[vector file](vectors.json). Check coverage against both assurance axes and compare
`projectTier` with these answers at valid integrity. The display generator uses the
projection and must not read the recorded answers.

Read the identity rows and time headers of both Markdown tables, the verdict and pairs
of each card in both SVG themes, each image description and the README alternative text.
Each view must assign the expected tier once to each pair. Reject missing, repeated,
unknown or contradictory bindings. Compare the examples with the separate S11 answers.
Check the tier field as well as the result for the offline success, failure and
unresolved name. No live publisher is needed for these checks.

The matrix only describes valid results. Keep the distinction between a key and a
publisher name, consumer overrides and the meaning of a time bound in the accompanying
explanation. Editors review this prose. A finite set of pairs cannot check arbitrary
natural language.

## S14. First use

In each README keep the outline entry for verification. A visible link must lead to the
unique heading containing the checked table. Check the first tier reference from the
top and from the examples heading separately, including results shown in code. Ignore
links in comments or code. Inline emphasis must not change the route. Keep the two
root example links and explain why the second can have anchored time and still earn HIGH.

## S15. A guarantee and an example

For every card, read the verdict, its evidence pairs and the common facts shown in
its heading. Check the same three parts of each accessible description. Use the
controlled labels `signature`, `name binding`, `authority` and `time anchor` for the
intersection in M15. Require the legend to identify the first coordinate as identity
and the second as time. Check these fields independently of the surrounding prose.

Read the identity and time fields in the two-document introduction. The observation
uses the publisher's own witness. When the time proof verifies, the pair is
`corroborated` and `anchored` and the result is HIGH. The explanation of TOP must
require `authoritative` and `anchored`. Check the example and the condition against
the corresponding S13 cases. Do not treat either statement as a live observation.

## S16. Absence after an attempt

Apply S8 to the full line before any write. For each coordinate, apply the M16 table to the
registry decision and the submission history. Record whether each target still needs a write.
A new observation may remove a planned write, never add one. Recheck the target immediately
before its step. Reject missing, repeated and out-of-order steps before publication.

A successful `npm publish` acknowledges submission. Read immediately, then wait at most
2, 4, 8, 16, 30, 30, 30, 30 and 30 seconds between observations while a version is still
absent or its tag lags. This budgets 180 seconds of scheduled waiting in addition to the time
spent reading. Each registry command has its own timeout. Stop early on confirmation or error.
A nonzero or interrupted write has an uncertain outcome. Stop without advancing.

On restart, inspect the entire line first. A protected but absent version allows only bounded
reads. No subsequent package may be submitted until it is visible on `latest`. If absence
persists, exit 1 and retain the evidence. A visible package with a lagging tag still exits 75
after any applicable wait. Invalid observations always exit 1. S4 remains restricted to its
two checks. No reason for resuming overrides these rules.

Before any submission step, run the S8 local archive check for **all** pending targets and
compare every visible target with the checkout. A failure here leaves all submission steps
unstarted. When a pending target becomes visible, perform S1 on that archive before confirming
its step. The earlier CI check may have seen only an absence. An unreadable or different file
blocks the next package.

## S17. Evidence on a new runner

Use the [release workflow](../../.github/workflows/release.yml) and [GitHub's list of jobs
for a workflow run](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run)
with `filter=all`. Only a new manual dispatch may start a live run. Keep the release concurrency
group. Read the history before the first possible write, using public metadata without new workflow permissions.
Discard the runner's temporary files between jobs. No outcome is inferred from log messages.

The reviewed boundary is [run 21](https://github.com/thelabmd/UST-Protocol/actions/runs/52802137765)
of workflow 328395778. The [delivery evidence](https://github.com/thelabmd/UST-Protocol/issues/189#issuecomment-8229262075)
covers every target through that run, including its failed read-back. Moving the boundary requires
another reviewed reconciliation. Check the current run identity, consecutive runs after the
boundary and every prior attempt. A missing run, job, step or manifest, unknown conclusion or
incomplete response stops admission. A new run cannot bypass an unreadable history.

Use a separate `Submit packages/…` step for every directory in the publisher's order. Treat
`success`, `failure`, `cancelled` and `timed_out` as possible attempts. Ignore only an explicitly
skipped step. Resolve name and version from the prior Git revision. A different version of the
same package is a different coordinate. Bind the local plan to one run and revision and consume
each step at most once. A dry run neither reads this history nor creates a submission plan.

## Evidence

| Model | Rule | Implementation in [policy.mjs](policy.mjs) | Fixed examples in [vectors.json](vectors.json) |
| --- | --- | --- | --- |
| [M1](MODEL.md#m1-registry-observations) | S1 | `publication` | `present`, `pending`, `first`, `lookup-failed`, `conflict` |
| [M2](MODEL.md#m2-release-differences) | S2 | `compareSurface` | `held-exports`, `unheld-exports`, `command-only`, `missing-command`, `unchanged` |
| [M3](MODEL.md#m3-version-evidence) | S3 | `versionRecorded` | `ordinary-version`, `wrong-package`, `longer-version`, `inline-version` |
| [M4](MODEL.md#m4-partial-releases) | S4 | `canResume` | `resume-line`, `normal-run`, `failed-probe`, `other-step` |
| [M5](MODEL.md#m5-one-decision-per-line) | S5 | `deliveryRecord` | `lockfile-only`, `deferred-date`, `missing-review`, `wrong-issue` |
| [M6](MODEL.md#m6-delivery-evidence) | S6 | `deliveryState` | `dry-run`, `deferred-event`, `partial-release`, `stale-latest`, `unread-tracker`, `awaiting-evidence`, `missing-install`, `verified-delivery` |
| [M7](MODEL.md#m7-workspace-dependency-records) | S7 | `siblingRangeDrift` | `matching-ranges`, `stale-range`, `missing-range`, `extra-range`, `moved-range` |
| [M8](MODEL.md#m8-publication-and-retries) | S8 | `publishAction` | `read-history`, `submit-one`, `wrong-workspace`, `final-observation`, `ordinary-run`, `pack-only`, `obsolete-promotion`, `conflicting-flags`, `first-publish`, `pending-publish`, `already-current`, `retry-lag`, `newer-tag`, `unknown-publish` |
| [M9](MODEL.md#m9-review-instructions-and-measurements) | S9 | `reviewCommand` | `review-checkout`, `review-tests`, `review-archives`, `retired-channel`, `local-server`, `different-artifact`, `unknown-source` |
| [M10](MODEL.md#m10-reader-package-selection) | S10 | `readerSelector` | `bare-package`, `scoped-latest`, `legacy-selector`, `other-package` |
| [M11](MODEL.md#m11-reproducing-a-printed-result) | S11 | `exampleResult` | `matching-verdict`, `wrong-promise`, `wrong-output`, `shared-mistake`, `failed-process`, `missing-result` |
| [M12](MODEL.md#m12-submitted-artwork) | S12 | `submittedArtwork` | `matching-panel`, `missing-panel`, `untracked-panel`, `stale-panel`, `regenerated-panel` |
| [M13](MODEL.md#m13-evidence-behind-a-verdict) | S13 | `verdictCoverage` | `reordered-pairs`, `swapped-verdicts`, `missing-pair`, `duplicate-pair`, `unknown-pair`, `duplicate-answer`, `empty-table` |
| [M14](MODEL.md#m14-first-use) | S14 | `guideAtEntry` | `both-entries`, `separate-links`, `late-link`, `outline-miss`, `earlier-use`, `broken-target`, `ambiguous-target`, `missing-use` |
| [M15](MODEL.md#m15-a-guarantee-and-an-example) | S15 | `commonEvidence` | `signature-only`, `name-guarantee`, `top-guarantees`, `one-observation`, `authority-without-time`, `no-guarantee` |
| [M16](MODEL.md#m16-absence-after-an-attempt) | S16 | `submissionAction` | `fresh-absence`, `lost-reply`, `accepted-invisible`, `visibility-regression`, `visible-on-restart`, `tag-behind`, `unreadable-after-write`, `missing-history` |
| [M17](MODEL.md#m17-evidence-on-a-new-runner) | S17 | `submissionSteps` | `only-first-ran`, `stopped-step`, `missing-step`, `wrong-step-order`, `unknown-conclusion` |

[The tests](checks.test.mjs) run the examples in both directions against this table and exercise both
gate programs with a local substitute for npm. The live CI steps still read the public registry.
