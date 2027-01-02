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
attempt, revision). With that prefix, `--history` collects previous attempts. Omit
further arguments to prepare the ordered plan. `--evidence` and `--unseen <directory>`
record observations. `--read <directory>` and `--submit <directory>` separate the last read
from a possible write. `--failed-read` checks a suspension. `--verify` checks the complete result. Without that prefix the only permitted operation is
`--dry-run`. It packs and checks all workspaces locally with npm lifecycle scripts disabled.
Reject obsolete, unknown, repeated and conflicting arguments before starting any command.

Before writing, observe the full line using S1. Skip only an exact version already at `latest`.
Refuse to move a newer tag backwards. An existing version whose tag lags blocks further writes
with status 75. Report incomplete or inconsistent observations as errors. Never edit tags.

Publish admitted missing versions in dependency order with an explicit `--tag latest`. Read each new
version and its maintained tag back before proceeding. Allow bounded propagation time, without
repeating a write. Recheck the entire line at the end, including skipped packages. S16 through S19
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
registry decision and the S18 evidence. Record whether each target still needs a write.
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
compare every visible workspace version with the checkout. A failure here leaves all submission steps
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
S19 also retains positive observations before a skipped step.

## S18. Who can establish freshness?

Run history collection before the live CI mirror. Scope observation capture to the
two real registry checks in that mirror. Each check must record one result per
workspace at the observed coordinate. Bind the evidence to this job, revision,
ordered inventory and check. Preserve positive observations even if a later archive
check or another gate fails. Standalone CI and dry runs require no release journal.

Reconstruct the S5 decision from the checkout. Compare the inventory with the root
workspaces and confirm S6 with the delivery observations and the tracker snapshot.
Reject missing, repeated, foreign, unreadable or incomplete input. A resumable
difference under S4 still requires both sets of observations. A deferred decision
cannot authorize a send. A verified line can only be checked.

Record the S5 result accepted by the delivery gate before it exits. Require the mirror's
own successful completion, including the S4 decision, before planning. Compare the checked
record with the current one when establishing the plan and again before a possible send.
A changed status, issue, target set, report link or review condition invalidates admission,
even if the manifests and registry answers still match.

For each coordinate apply M18 before the publisher reads npm again. Only a pending
target with S8-eligible absence at **both** checks and no earlier exclusion can enter S16 as
`fresh`. A possible submission gives `attempted`. Prior visibility or an
ineligible coordinate gives `seen` for the purpose of the M16 table. A newer
`latest` at either check is a hard failure, even for an absent version. Compare
visible archives and check every pending local archive before the first send.
Recheck each coordinate in order. A positive read can remove a planned send.
No later absence, successful check or change of checkout can restore it.

## S19. What survives a stopped runner?

Keep the following steps in the serialized [workflow](../../.github/workflows/release.yml).
Use the S17 job records, including skipped steps. Require one complete ordered
sequence for each earlier attempt. Reject unfamiliar layouts and incomplete evidence.
Resolve each retained directory at the corresponding Git revision. A failed or skipped
history collection must precede all live observations and writes.

1. After the mirror and planning, record which coordinates remained unseen across
   both checks and the plan. Run this recording path even after an ordinary failure.
   A successful `Unseen packages/…` step is the positive witness for that coordinate.
   It checks the local record before making the witness usable. A skipped or interrupted
   witness after live preflight began excludes that version on a later runner.
   These witnesses carry observations only. They cannot authorize a send by themselves.
2. Run `Read packages/…` immediately before each possible submission. Require the
   plan and the previous confirmation. Confirm an already available version here,
   including the archive comparison if it first appeared after planning. Only a
   still-eligible absence can request the separate `Submit packages/…` step. Consume
   the local permission exclusively before invoking npm. A possible submission is
   protected by S17 regardless of its outcome.
3. For a failed final lookup, stop the job. Apply [S21](#s21-what-survives-a-failed-lookup).
   A separate successful `Confirm failed read` must attest the failed lookup before the send boundary.
   Only that combination with a skipped submission allows the next runner to try
   fresh checks. An interrupted or completed read without that evidence can have
   seen the version. Retain the exclusion even if the submission step was skipped.
4. Require the final confirmation of every workspace. Recheck S8 across the entire
   line. Never replay a send to reconstruct lost evidence.

A missing witness can cost availability. Reconcile such a case against the registry
and retained run history before reviewing a new boundary. Neither a local runner file
nor a free-text dispatch input can supply the missing evidence.

## S20. Which bytes can be sent?

During S16 preflight keep the exact local tarball for each planned send in the isolated
job directory. Record its SHA-512 digest and that of every regular file extracted from it,
including `package.json`. Check the package coordinate, entry point and the corresponding
files in the checkout. Use the same relative file rules as the S1 comparison.

Before requesting the submission and again at the boundary, require the stored file
and the checkout to match the record. Reject a missing, replaced or unreadable file before
invoking npm. Pass the checked [local tarball](https://docs.npmjs.com/cli/v11/using-npm/package-spec/)
to [npm publish](https://docs.npmjs.com/cli/v11/commands/npm-publish/) with `--ignore-scripts`,
`--workspaces=false` and `--tag latest`. No second packaging of the working directory is
permitted. Keep the S1 archive comparison on read-back. The S17 rule still protects
a submission step that stopped before npm. A dry run retains no candidate.

## S21. What survives a failed lookup?

Record one outcome per attempted npm lookup, in order, before interpreting the exact
version, version list or tags. Keep only the outcome. Never retain response bodies.

* `missing` requires a completed unsuccessful command with an isolated structured
  `E404` error.
* `unavailable` requires an unsuccessful lookup with no output or an isolated error
  other than `E404`. An interrupted command with output may have supplied data.
* `reply` covers every successful command and any other output, including incomplete
  or contradictory data.

Apply this rule only when S1 fails. The entire release must stop. Only `unavailable`
alone or `missing` followed by `unavailable` can preserve the S19 witness. For every
other failure, withhold that witness even when no version appeared in the list.
The same rule applies in both gates, during planning and at the final read. A later
dispatch still requires the complete S18 checks. Successful observations continue
through S8.

## S22. What may run early?

The optional local command `npm run ci:local -- --overlap` checks the staged
candidate. It must refuse other flags, incomplete history, unstaged changes,
untracked inputs and ambiguous command selection. Before copying anything,
compare the repository, working tree, index, object directory and revision
resolved by Git in the command environment with a clean Git lookup. Repeat
this comparison in the copies. Ordinary CI, release,
dry-run and recovery keep their existing execution order.

Use two temporary checkouts of the same commit and index. In each, install
the lockfile offline with lifecycle scripts disabled. The two copies must not need
an install hook or a workspace build. Refuse an unavailable dependency, a declared
install script, a non-regular input or a path hidden from ordinary Git comparison.
In the new copies only, compare the directory layout, permissions, installed
file contents and local link targets outside the index. Both copies must
match after installation, at the join and at completion. Refuse extra files
outside the installation, links escaping the copy and special files. Do not
copy or enumerate the caller's ignored files.

Run the exact release test file once with Node's native test runner
in one checkout. Run all preceding commands in order in the other. Wait
for the test process and check both trees before continuing in that order.
An unverified test result or a changed checkout stops the sequence here.
Never accept a report from disk, another invocation or another checkout.

Compare the native terminal events in order with the [reviewed scenario
names](cases.json) and the vector names in the evidence table below. Require
one top-level plan for the required suite and one case plan within it (S25).
Ordinary full runs also check the observed order against
these names so a missing test cannot silently leave the list out of date.
A developer's explicit `--test-name-pattern` can select a nonempty subset for
diagnosis. Neither acceptance command selects a subset. Under S25, for both schedules
a duplicate, omission, unexpected name, skip, todo, additional
nesting, error or abnormal exit fails the run. Check the original candidate and
both temporary checkouts again before reporting success. These checks cover
the tracked inputs at the boundaries. They assume an isolated working area
and cannot detect a change that is made and undone between observations.

## S23. What did a failing process establish?

For each required observation, start a fresh Node child of the vacuity
battery with `--vacuity-report` and a dedicated IPC channel. Wait for close.
A signal, child error, missing or repeated report, wrong suite, empty run,
invalid count, or disagreement with the exit status fails the battery.
Keep the ordinary command's diagnostics separate and let them drain on exit.

The conformance report supplies the number of executed assertions and the
ordered names of the failures. Require the number executed to equal the sum
of successes and failures. Compare whole names with the registry and the
suite manifest. Each registered name must occur in the unmodified manifest.
Report any additional failures reached only under mutation separately and
give them no coverage credit. Keep diagnostics out of the name on failure.
An independent refusal of the in-process registry check invalidates the
run even if a different check failed as expected. The byte suite reports the length of its failure list
before any limit on printed examples. Keep the existing required detections,
coverage floors and maximum of 55 unreached registered checks.

## S24. Where did the test command fail?

After the local mirror has refused the release test command, show the
process outcome when available. For both schedules, use the diagnostic TAP
stream only to locate failed cases against the reviewed list. In a flat
report use top-level `not ok` lines. When the exact release suite header is
present, use only its direct children at four spaces of indentation.
Require the one-based number and exact name to agree. Ignore deeper output,
duplicates, mismatches and invalid positions. List up to five positions
without echoing the diagnostic text. If the inventory is ambiguous or no
entry matches, say that the position is unavailable.

The positions follow the order in S22. Read the attempt names first,
then the fixed examples in evidence-table order, then the remaining check
names. Text has no part in accepting a result or authorizing recovery.

## S25. Did the required tests finish?

In the ordinary workflow run the release [suite](suite.mjs) with the
[required reporter](required.mjs). The local mirror, dry run, release
and recovery use the same command. Maintain the independent
[workflow inventory](../assurance-map-gate.mjs) for both the reporter
and the suite. A command that bypasses the reporter fails that check.

1. Collect the declarations from the test files. The reviewed entry
   registers exactly one native suite named `UST release controls`.
   Within it, [the case runner](scenario.mjs) must match the declarations
   to the full inventory in order and execute them serially. Reject late
   registrations, missing functions and callback-style completion.
2. Require an immediate return of `undefined` or a native promise
   fulfilled with `undefined`. Record a return only after it succeeds.
   Before the suite can pass, compare the entered, returned and completed
   names with the expected sequence. Direct diagnostics may run a nonempty
   subset under S22. They never supply the workflow result.
3. Outside the suite require the following native events, in order, while
   draining the whole stream. Each case must pass at depth one from the
   case runner, with its one-based ordinal. The suite's inner plan must
   count those cases. The suite itself must then pass at depth zero as
   the first and only suite. Both the inner plan and suite pass must come
   from the reviewed entry. A final root plan must count exactly one.
   Reject any other pass or plan, any failed event or unsuccessful
   summary, skipped or unfinished case, or missing completion.
4. Compare the observed suite name, root count, case plan and ordered
   passes with the required suite and independent inventory. A zero exit,
   printed success lines or a summary cannot fill any missing event.
   The ordinary reporter must preserve TAP for diagnosis. S24 applies
   after a refusal. S4 grants no exception for the suite.
5. The entry must reach its final file hook and observe the event loop
   drain after that hook. Until both happen, turn a zero exit into a
   failure. Preserve a nonzero exit. The suite can pass before an earlier
   file hook interrupts the worker. The four `fileCases` in the
   [vector file](vectors.json) keep every case and the suite successful
   while changing how the enclosing file finishes.

## S26. Which test does the workflow reach?

The ladder must resolve the existing references to `checks.test.mjs`
through the reviewed release command. Use the same single-line workflow
steps as the local mirror. Require exactly one command naming the
release-checks directory and an exact match to the full reporter and
suite invocation. Require the test file and both programs to exist.

In the entry module, skip only blank lines and whole line comments
before the first statement. Recognize all JavaScript line terminators.
Require that statement to be exactly `import './checks.test.mjs';`.
Reject a missing edge, a neighbouring file, a string, a block comment
or a dynamic import. Other ways of loading the tests require a new
review. The assurance map separately checks the actual command and
grades the two programs it invokes.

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
| [M8](MODEL.md#m8-publication-and-retries) | S8 | `publishAction` | `read-history`, `submit-one`, `wrong-workspace`, `final-observation`, `ordinary-run`, `pack-only`, `obsolete-promotion`, `conflicting-flags`, `first-publish`, `pending-publish`, `already-current`, `retry-lag`, `newer-tag`, `unknown-publish`, `read-before-send`, `record-observations`, `unseen-workspace`, `interrupted-read`, `unknown-read-workspace`, `conflicting-observations` |
| [M9](MODEL.md#m9-review-instructions-and-measurements) | S9 | `reviewCommand` | `review-checkout`, `review-tests`, `review-archives`, `retired-channel`, `local-server`, `different-artifact`, `unknown-source` |
| [M10](MODEL.md#m10-reader-package-selection) | S10 | `readerSelector` | `bare-package`, `scoped-latest`, `legacy-selector`, `other-package` |
| [M11](MODEL.md#m11-reproducing-a-printed-result) | S11 | `exampleResult` | `matching-verdict`, `wrong-promise`, `wrong-output`, `shared-mistake`, `failed-process`, `missing-result` |
| [M12](MODEL.md#m12-submitted-artwork) | S12 | `submittedArtwork` | `matching-panel`, `missing-panel`, `untracked-panel`, `stale-panel`, `regenerated-panel` |
| [M13](MODEL.md#m13-evidence-behind-a-verdict) | S13 | `verdictCoverage` | `reordered-pairs`, `swapped-verdicts`, `missing-pair`, `duplicate-pair`, `unknown-pair`, `duplicate-answer`, `empty-table` |
| [M14](MODEL.md#m14-first-use) | S14 | `guideAtEntry` | `both-entries`, `separate-links`, `late-link`, `outline-miss`, `earlier-use`, `broken-target`, `ambiguous-target`, `missing-use` |
| [M15](MODEL.md#m15-a-guarantee-and-an-example) | S15 | `commonEvidence` | `signature-only`, `name-guarantee`, `top-guarantees`, `one-observation`, `authority-without-time`, `no-guarantee` |
| [M16](MODEL.md#m16-absence-after-an-attempt) | S16 | `submissionAction` | `fresh-absence`, `lost-reply`, `accepted-invisible`, `visibility-regression`, `visible-on-restart`, `tag-behind`, `unreadable-after-write`, `missing-history` |
| [M17](MODEL.md#m17-evidence-on-a-new-runner) | S17 | `submissionSteps` | `only-first-ran`, `stopped-step`, `missing-step`, `wrong-step-order`, `unknown-conclusion` |
| [M18](MODEL.md#m18-who-can-establish-freshness) | S18 | `releaseScope` | `two-absences`, `outside-delivery`, `seen-at-delivery`, `seen-at-comparison`, `lagging-at-comparison`, `prior-check-no-send`, `earlier-attempt`, `changed-version`, `incomplete-comparison`, `duplicate-coordinate`, `deferred-no-send`, `closed-before-send`, `deferred-replaced`, `mirror-incomplete`, `different-issue`, `earlier-newer-tag` |
| [M19](MODEL.md#m19-what-survives-a-stopped-runner) | S19 | `retainedEvidence` | `pending-before-stop`, `observed-before-stop`, `unrecorded-preflight`, `read-failed-safely`, `read-failure-unconfirmed`, `checked-before-cancellation`, `read-cancelled`, `reply-lost`, `confirmed-submission`, `send-without-check`, `no-live-preflight`, `unrecognised-state` |
| [M20](MODEL.md#m20-which-bytes-can-be-sent) | S20 | `payloadMatches` | `checked-archive`, `other-tarball`, `changed-entry`, `missing-entry`, `no-manifest`, `outside-tarball` |
| [M21](MODEL.md#m21-what-survives-a-failed-lookup) | S21 | `failedObservation` | `exact-unavailable`, `catalogue-unavailable`, `exact-before-outage`, `tag-without-entry`, `rejected-exact`, `unreported-read`, `unfinished-read`, `unexpected-third-answer` |
| [M22](MODEL.md#m22-what-may-run-early) | S22 | `completeRun` | `one-execution`, `missing-case`, `equal-count`, `changed-order`, `extra-case`, `wrong-plan`, `earlier-run`, `other-revision`, `dirty-output`, `no-plan`, `empty-roster`, `repeated-name`, `unconfirmed-suite` |
| [M23](MODEL.md#m23-what-did-a-failing-process-establish) | S23 | `observedFailures` | `named-failures`, `clean-observation`, `limited-display`, `lost-tail`, `no-observation`, `two-observations`, `wrong-suite`, `foreign-suite`, `wrong-exit`, `failure-without-names`, `no-termination`, `wrong-total`, `empty-observation`, `empty-label`, `negative-evidence`, `partial-display`, `nonintegral-observation` |
| [M24](MODEL.md#m24-where-did-the-test-command-fail) | S24 | `reportedPositions` | `first-position`, `same-name-wrong-position`, `unknown-position`, `prefix-label`, `prefixed-diagnostic`, `duplicate-label`, `no-output`, `malformed-position`, `repeated-diagnostic`, `unknown-inventory`, `bounded-diagnostic`, `only-success-lines`, `suite-position`, `suite-outer-only`, `suite-deeper-output`, `suite-wrong-position` |
| [M25](MODEL.md#m25-did-the-required-tests-finish) | S25 | `completedPlan` | `complete-pair`, `absent-plan`, `only-file`, `unfinished-case`, `unscheduled-pass`, `reordered-pair`, `repeated-pass`, `duplicate-plan-name`, `empty-required-plan`, `missing-completion`, `blank-required-name`, `textual-count`, `passes-without-suite`, `other-suite`, `no-root-plan`, `empty-root-plan`, `extra-root`, `textual-root` |
| [M26](MODEL.md#m26-which-test-does-the-workflow-reach) | S26 | `releaseRoute` | `scheduled-import`, `no-step`, `two-steps`, `raw-command`, `diagnostic-command`, `commented-import`, `only-comment`, `quoted-import`, `dynamic-import`, `neighbouring-file`, `other-statement`, `line-separator` |

[The tests](checks.test.mjs) run the examples in both directions against this table and exercise both
gate programs with a local substitute for npm. The live CI steps still read the public registry.
