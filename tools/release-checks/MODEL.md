<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# What a release check can establish

The [release policy](../../CHANGELOG.md#release-policy) governs the workspace. These rules describe evidence
about a package at the time of a check. They make no change to the UST wire format.

## M1. Registry observations

For each workspace package let `v` be its version and `V` the set of published versions. An exact lookup
and the version list must agree. Membership gives **published**, confirmed absence gives **pending**.
If neither the package nor its version is visible, label that observation `first`. Neither this
label nor **pending** establishes that a submission has never been attempted (M16).
An unsuccessful observation or contradictory answers give **unknown**. These outcomes are disjoint.
For a complete check, the number of published plus pending versions equals the number of workspaces.
An unknown result must remain visible and blocks the check.

## M2. Release differences

Let `t` be the version selected by `latest`. For comparable packages, let `E` denote the names of direct
export declarations inspected by the check, and `B` the declared command names. Measure the sets
`E(v) ∖ E(t)` and `B(v) ∖ B(t)`. A change in the bytes of a common command's entry file is a separate
observation. These measurements cannot establish equivalence of program behavior.

A declared hold applies to a package exactly when the core line is marked unpublished and `v > t`.
It can admit additional declarations or commands. It cannot change a measured count, turn an unreadable
artifact into a comparison, or excuse a difference at the same published version. A CLI-only package
contributes to command coverage. It contributes no module comparison.

## M3. Version evidence

A version belongs to a package. A non-core package is traced when a numbered release row identifies
that package and its exact version together. An unrelated occurrence of either component is insufficient.
The core has its own release heading. A traced workspace has evidence for every manifest.

## M4. Partial releases

Ordinary CI requires all checks to pass. In an explicitly requested release recovery, the only tolerable
failures are the known differences caused by a partially published line. If any failure is of another kind,
the run fails. A recovery that tolerates a difference must say so.

## M5. One decision per line

Let `W` be the set of exact workspace coordinates (name and version) and `T ⊆ W` the nonempty set
intended for publication on this line. Three packages already on npm when the other seven are
selected do not constitute a partial release. A root lockfile correction leaves both sets unchanged.
It creates no new delivery obligation and cannot retire an existing one.

One open issue carries the decision for the entire outstanding set. A deferral records the consumer
impact, the reason and a date or named event for review. Reaching that condition calls for a decision.
It grants no authority to publish. The heading records only the core version's presence on npm.

## M6. Delivery evidence

For a complete observation let `P ⊆ W` be the versions found on npm with matching archive contents
and `L ⊆ P` those also selected by `latest`. Every absent target must be accounted for (`W ∖ P ⊆ T`).
Unknown observations and failed checks block the decision. A timeout supplies no observation.
A fresh read can supply one. A saved answer cannot substitute for a failed refresh.

* With `P ∩ T = ∅` and `L = P`, the line is pending or explicitly deferred.
* With `L ≠ W`, either a landed target or a lagging maintained tag means partial delivery.
  The issue stays open.
* With `L = W`, the line awaits evidence until a report records provenance for `T` and a clean
  consumer install of `W`. Only the conjunction establishes verified delivery.

CI, a packaging rehearsal and skipping an existing version supply none of the missing observations.
An issue can close after verification without changing the historical link.

## M7. Workspace dependency records

Let `N` be the set of names declared by the workspaces. For each consumer (the root or a
workspace), project its manifest and its lock entry onto pairs `(dependency field, name in N)`.
Each projection is a partial map whose values are the declared range strings. The maps must
have the same domain and agree at every point. A pair on only one side is missing or extra.
A pair with two different strings is stale, even when both ranges allow the same version.

A workspace link can load the correct local code in all three cases. A successful install
therefore cannot establish this equality. Third-party resolution is a separate observation.

## M8. Publication and retries

For each coordinate in the ordered release line, S1 classifies the exact version and the
catalogue. A confirmed absence is necessary for publication. M16–M19 add scope and history checks. An existing version can
be skipped only if the maintained tag selects it. A known older tag is a partial release, even
when every version exists. An unknown observation or a newer tag blocks the operation.

The only registry mutation is publication of a missing version directly on `latest`.
Invalid options and a dry run allow zero mutations. Repeating a completed line also allows
zero mutations. Success of the publishing step requires a final observation of `L = W` from M6.
This alone cannot establish provenance or what a consumer installed.

## M9. Review instructions and measurements

Let C be a clean checkout at a recorded Git commit and A(p, t) the archive obtained for
package p through npm's maintained tag at time t. A measurement is a pair (source, value).
For a claim about C, the instructions must select C and the measured value must agree.
Equality of counts alone does not establish equality of sources. Even a matching package
version does not identify a Git checkout.

In particular, let T(C) be the set of names returned by the checkout's MCP registry. Its
cardinality belongs to C. A reviewer can independently capture the version and integrity
of each A(p, t), including while a release is pending. No checkout count follows from
that observation. A notice about a newer MCP release also belongs to this second path.

## M10. Reader package selection

For a workspace package p, let D(p) be the two spellings {p, p@latest} under the default npm
configuration. An introductory install or client command selects the maintained distribution
exactly when its package argument belongs to D(p). This is a rule about the selector.
The version resolved at time t and the tools in that version are observations as in M9.

## M11. Reproducing a printed result

For a fixed input x and policy p, write V(x, p) for the expected sequence of output lines.
Let D be the sequence promised by a page and E the sequence obtained by running its example.
The claim holds exactly when the example finishes successfully and E = D = V(x, p).
Agreement of E and D alone would let a changed program and a changed explanation confirm
the same mistake. The program can successfully demonstrate an invalid document.

Time and identity are distinct inputs. With valid integrity, the tier projection gives TOP
exactly for authoritative identity and anchored time. Replacing authority with corroboration
or removing the time proof leaves HIGH. A consumer assertion and its acceptance are also
distinct inputs. Acceptance preserves the origin of the assertion.

## M12. Submitted artwork

Let G be the set of paths emitted by the generators, I the Git index and W the working tree.
For each p in G the generator determines a nonempty byte string B(p). Require both I(p) and
W(p) to be defined and equal to B(p) before writing any file. Checking only W after writing
B loses the distinction between an omitted submission and a correct one. Enumerating only
the submitted files loses the missing path itself.

## M13. Evidence behind a verdict

For a completed verification with valid integrity, let I be the identity strengths and T
the time strengths in [F.5.0](../../spec/UST-1.0-formal-model.md#L623-L631). Each pair
(i, t) in I × T earns exactly one tier. There are six pairs. In particular a time anchor
alone cannot turn corroboration into authority. The [verification rules](../../spec/UST-1.0.md#L129-L155)
also distinguish a decided failure (INVALID, tier NONE) from an incomplete determination
(INDETERMINATE, no tier field). Neither belongs in a table of successful verdicts.

Let E be the independently recorded triples (identity, time, tier). For each published
view, recover its triples from the visible labels. Require a bijection on (identity, time)
with E and agreement on the tier at every pair. A repeated pair is an error even if both
copies give the right answer. Order and emphasis carry no evidence.

The live projection and each view must satisfy this condition separately. Generating every
view from the same wrong answer would still give perfect agreement among the views.

## M14. First use

In each README a reader can start at the beginning or enter at the verification example
in the outline. A tier printed in a code sample also counts as a first use.
For each start s let u(s) be the first reference to a successful tier at or after s.
A route exists when a visible link to the unique explanation occurs in [s, u(s)].
A link above the examples can help a sequential reader while missing the reader who
enters through the outline. A link below the first example is too late for both.

## M15. A guarantee and an example

Let F(i, t) contain the facts established by a successful verification. All six pairs
include a checked signature. A corroborated or authoritative identity adds a name
binding under the verifier's policy. An authoritative identity also establishes
authority. Anchored time adds a time anchor.

The facts common to a nonempty set of pairs are the intersection of their F values.
A card summarizes **all** pairs for its tier. A particular observation can establish
more. For example, an anchored observation with corroborated identity has a time
anchor, but the HIGH card cannot promise one. A correct list of pairs can still
mislead if its caption promises a stronger fact or the legend reverses the axes.

## M16. Absence after an attempt

The same observation in M1 can follow two histories. No write was attempted, or a write reached
npm and is still invisible. A process using only that observation must make the same decision in
both histories. If it can start a release, it can also submit a duplicate. More time between reads
cannot resolve a lost response.

Let `H` contain the exact (package, version) pairs whose submission steps may have run since the
last reconciled release. Let `C` contain pairs observed on `latest` when preparing the plan.
A submission requires M8's affirmative decision **and** absence from `H ∪ C`. Before issuing it, add
the pair to `H`. Acknowledgement changes the reason for waiting but grants no further write.
Before the first write, every planned submission must pass the local archive check and every
visible workspace version must pass the S1 file comparison. One failed check rules out all writes in this run.
Advancing to the next package requires visibility on `latest` and the S1 file comparison.

| M8 observation | Fresh | Attempt uncertain | Acknowledged | Already seen |
|---|---|---|---|---|
| Consistent absence eligible for publication | submit | wait | wait | wait |
| Exact version on `latest` | skip | skip | skip | skip |
| Exact version with older tag | lagging | lagging | lagging | lagging |
| Unknown, inconsistent or newer tag | reject | reject | reject | reject |

Waiting repeats reads within a bound. Exhaustion leaves an unconfirmed attempt, never a new
permission. A known lagging tag retains M4's separate meaning. A contradictory read stops the
process even when another package is waiting.

## M17. Evidence on a new runner

Count attempts, including those for which the caller never received an answer. One named step
per package puts the possible write inside a boundary visible outside the runner. A completed
step marked `skipped` cannot have issued a write. Any step that may have started protects its
coordinate, even if it failed before reaching npm. A timestamp alone cannot make that distinction.

For each prior execution, require the complete ordered set of submission steps. Map each
protected step to the package manifest at **that execution's revision**, then take the union
over the executions. A later skipped step cannot erase an earlier attempt. Another commit with
the same package version cannot erase it either. An incomplete history cannot prove that the
set is empty.

This argument covers the serialized release workflow, its retained records and the reviewed
boundary after a completed delivery. M18 and M19 also require prior observations. It cannot
detect a write made independently of that workflow. A false positive can stop a release and
requires investigation. It cannot authorize a second write.

## M18. Who can establish freshness?

In [round 291](https://github.com/thelabmd/UST-Protocol/issues/189#issuecomment-8232834605)
the caller of M16 could label a version fresh after another check had seen it. M17 also lost
an observation made before a different package stopped the job. A skipped submission settles
only the question of an attempt in that step.

Fix a checkout and its M5 decision. The inventory `W` is the domain of the checks. Only a
pending decision can supply a set `T` for writing. Deferral and verified delivery supply
the empty set. Neither a manual dispatch nor a recovery reason enlarges that set.

For an exact coordinate keep two kinds of evidence across runs.

* `V` contains versions previously visible, including a version with an older maintained tag.
  Loss of evidence that a version remained unseen also excludes it from a first submission.
* `H` contains versions for which a submission could have started. Count the attempt even
  if its caller lost the reply. A failed registry read alone makes no such attempt.

Both exclusions accumulate by union. They survive a different revision using the same
coordinate. Neither establishes present availability or that the current files match.

The decision belongs to that same observation. Let `d` be the S5 record accepted by
the delivery check. Replacing a deferred `d` with a pending one can keep the same seven
coordinates, checkout identifier and registry answers while creating a new permission.
The record used to establish and consume `U` must still equal `d`. An accepted mirror
and an unchanged inventory are separate prerequisites.

Let `D` and `B` be the sets with M8-eligible absence at the delivery and version checks
of the current release. An absent version below a newer maintained tag fails this test.
A later retreat of the tag cannot turn the earlier observation into permission.
Both observations must cover exactly `W`, agree with the checkout and satisfy their gates. Before planning, the unused permissions are

`U₀ = (T ∩ D ∩ B) ∖ (V ∪ H)`.

A positive observation removes its coordinate from `U`. Before a possible send remove
the coordinate as well. A send requires membership immediately before that transition.
Merely requiring `U′ ⊆ U` would allow a constant set and repeated sends. By induction on
observations and attempts, a removed coordinate cannot be sent again while its evidence
is retained. M19 gives the restart condition for that argument.

Readiness also requires a current M8 absence, a checked local archive (M20), successful
preflight for the whole line and confirmation of every predecessor in the release order.
If core and MCP are due, the ready set can move from core alone to empty to MCP alone.
The last change follows confirmation of core. It adds no permission.

## M19. What survives a stopped runner?

Keep evidence of **observation** separately from evidence of **action**. A later runner
needs a durable answer for each coordinate before the first possible send, including those
whose turn has yet to come. A completed check of Light followed by a lost reply for core
must still exclude Light if its version disappears. A previously absent Light must remain
eligible after core is confirmed, subject to all fresh checks.

A read immediately before a send can fail without a write. If the read and send share
one failure outcome, recovery cannot distinguish that execution from a lost reply.
Give them separate boundaries. A positively identified failed read before the send
suspends progress. An interrupted read with no such proof may have seen the version.
A possible send always contributes to `H`.

For each prior run, retain the coordinates with no proof of remaining unseen and
those whose send boundary may have been entered. Resolve both at the old revision.
Take the unions over the M17 interval. Missing history cannot yield an empty union.
A dry run supplies neither kind of evidence. A failed preflight can contribute observations
without consuming a send.

This argument assumes serialized jobs, complete retained workflow records and the
reviewed starting boundary in M17. An independent writer or two consistently stale
answers before the first observation are outside the guarantee. Lost proof may prevent
progress until reconciliation. Time alone cannot restore a permission.

## M20. Which bytes can be sent?

A name and version identify the slot at the registry. Two source directories with the
same manifest can produce different archives for that slot. Let `a` denote the checked
archive and `F` its map of relative file names to contents. The manifest belongs to `F`.
Let `b` be the file offered for submission and `C` the current checkout.

Require `b = a` and `C(p) = F(p)` for every `p` in the domain of `F`. The two conditions
are independent. A replacement archive can accompany an unchanged checkout. A changed
entry point can accompany the original archive. A new file outside the checked archive
cannot join it during submission.

This model uses digests as identifiers for the checked bytes in one trusted job.
The archive is local to that job. A restart must run the checks again. Neither this
comparison nor the existence of a prepared archive establishes a registry write.

## M21. What survives a failed lookup?

For an unsuccessful M1 observation, distinguish **no reply** from a **rejected reply**.
The exact lookup can return absence while `latest` names the target and the list omits
it. This observation fails M1. If the tag recedes, a later check can see the same
absence as after a network failure. Only the latter history can certify that no reply
exposed the target. Testing membership in the list cannot distinguish the two.

For one observation in query order write `M` for a confirmed missing resource,
`F` for failure without registry data and `R` for a reply or possible partial data.
A successful command contributes `R` before validation of its fields. For a failed
observation the set of traces that preserve eligibility for fresh checks is

    K = { (F), (M, F) }.

This is exhaustive. Without a reply the first lookup either fails or establishes
absence. In the latter case only failure of the second lookup remains, since two
confirmed absences complete the observation. Any other failed trace loses proof of
remaining unseen. In particular `(R, F)` and `(M, R)` both exclude a first send.
Membership in `K` gives no permission to send. M18 and M19 still apply.

## M22. What may run early?

Write the ordinary CI sequence as `P · T · Q`. Here `T` is the complete offline
test of the release controls. In [#193](https://github.com/thelabmd/UST-Protocol/issues/193)
the same two names passed in separate processes although the second test
failed in the original process. The first test had left a value in memory
that the second test checked. A complete list of names cannot establish
independence between tests. Keep `T` in one process, in order.

Let `x` identify a commit and the full set of staged paths, modes and objects.
The stage matters because two proposed changes can have the same parent.
Let `r` identify one invocation. Let `E` be the nonempty ordered sequence of
distinct tests required by the reviewed scenarios and the fixed examples.
All commands must resolve their repository from their own working directory.
Otherwise a gate can read another revision even while the files in the two
observed checkouts still match. An observation of `T` is usable only if

    invocation = r
    starting checkout = finishing checkout = x
    successful cases = E in order
    planned case count = length(E)
    observed completion of the one enclosing suite (M25)

and the command completes normally with no failures, skips or unfinished
work. A repeated name in place of a missing one preserves the count. A stale
result can preserve even the whole sequence.

The expensive part of `P` deliberately mutates files and restores them.
In a shared checkout, reading a file during that interval is observably
different from reading it after restoration. In independent checkouts of
`x`, those writes are invisible to `T`. The latter uses its own temporary
registries, histories and publisher processes. With the same locked install,
no shared writable inputs and no changes left behind, these two branches can
overlap. The observation of the public registry in `Q` still follows both.

Git alone cannot witness that independence. Let `I` be the set of paths,
modes, installed bytes and local link targets outside the index of a new
copy, excluding Git's own metadata. Require the same `I` for both copies
after installation, at the join and at completion. A marker under
`node_modules` written by `P` changed the result of `T` in a serial control.
The same happened from `T` to `Q`. Checking only the commit and index let
both failures disappear when the two copies were used.

Sequential elapsed time is approximately `p + t + q`. Overlap can reduce it
to `max(p, t) + q` plus preparation and contention. It cannot remove the
work of either branch. Compare total processor time separately. The argument
does not apply if a test starts consuming a side effect of another command.

## M23. What did a failing process establish?

The first paired run of the optional schedule in
[#193](https://github.com/thelabmd/UST-Protocol/issues/193) passed all 249
release tests on both Node versions. One run still stopped at the vacuity
battery. Its original failure detail was unavailable.

A separate control found a reproducible loss. The suite announced 102
failures. An ordinary reader received 72 lines in one run. With a delayed
reader only 44 arrived. The process exited with status 1 every time.
Recovering a complete list from the status and a prefix is impossible.
A second suite deliberately prints at most 12 examples, even when more
assertions fail.

For a child invoked on one deliberate change, let `p` and `f` count passed
and failed assertions. A usable observation requires exactly one report
from that child, on its own channel, and normal termination. Require

    p, f are nonnegative integers
    p + f > 0
    status = 0 if f = 0, otherwise status = 1
    number of reported failures = f

For conformance, every failed invocation must supply its check name.
A registered check is reached if its exact name occurs in at least one
such list. Repeated invocations do not create more registered checks.
A name must identify the same assertion when it passes and when it fails.
In the first structured trial, adding an unclassified export changed one
name by appending the export itself. The live registry then reported that
the original assertion was missing. A substring search had hidden the
disagreement. Reserve variable details for the diagnostic field.

The original suite manifest is the set of names reached on a successful
unmodified run. We initially required every failure to belong to that set.
One mutation took two conditional branches that the original inputs never
reached. Both extra assertions failed. Their names belong in the report.
Only the intersection with the original set measures coverage of that set.

The byte suite also checks relationships and coverage. Its failure count
measures assertions and cannot establish a count of distinct vectors.

A missing observation is a third outcome. It cannot establish that a
suite detected a change or that the suite was silent. Reject the battery
even if another observation detected the change.

## M24. Where did the test command fail?

In the second comparison for [#193](https://github.com/thelabmd/UST-Protocol/issues/193)
the ordinary mirror refused the release test command on both Node versions.
Running the same test file again passed. The retained summary could identify
the command but could not establish which test had failed. In a separate
control, failing the first or the second test left the same summary.

Let `E` be the reviewed sequence from M22. After a refusal, a diagnostic
line may suggest a position `i` only if its number is in range and its
entire label equals `E[i]`. Positions start at one. Without a matching
observation the location is unknown. A process can exit before naming a
test, and a partial stream may omit further failures. A suite failure is
separate from a case failure. Its position in the root plan cannot identify
a case in the enclosed plan.

The decision precedes this comparison. With or without a matching line,
the result stays refused. A text stream cannot establish completeness,
correctness, or permission to continue.

## M25. Did the required tests finish?

In [#193](https://github.com/thelabmd/UST-Protocol/issues/193), replacing
one of 279 tests with a TODO under its original name left the command
successful on both supported Node versions. The runner reported 278
passes and one TODO. An empty file also exited successfully. It removed
the hook that was meant to notice missing cases.

An external count and an exact list of names still admitted a bare test
name with no body. We then checked body entry and completion in a final
hook. Two more controls refuted that design on Node 20 and 22.

- Calling a generator returned an iterator. Its first assertion never ran.
  The runner reported a pass.
- A reduced file registered three names directly and left the last one
  without a function. After all three results had arrived, an earlier hook
  exited with status zero. The hook checking the bodies never reported.
  The external observer saw three passes out of three.

Let `E` be the nonempty, ordered sequence of distinct cases in M22.
Let `B` record entry into each registered callback, `R` its successful
return or fulfillment, `H` completion observed by the per-case hook
and `P` the runner's terminal passes from that registration site.
Require all of the following together.

    B = R = H = P = E
    one plan of |E| cases inside one required suite
    the suite itself passes after its final checks
    one root plan containing only that suite
    normal completion without a failure, cancellation, skip or TODO

A case may finish without a value, synchronously or through a native
promise. An iterator or a collection of promises supplies no evidence
that the deferred work finished. Returning any other value lies outside
this contract. The tests and their final checks belong to the same suite.
The last case can pass while a final check still fails. In a reduced
run on Node 22 the suite failed but the process exited with status zero
and its summary indicated success. A summary cannot overrule that failure.

One further control exited from a file hook after the suite had passed.
Both plans still matched on both Node versions. Require the file's final
hook and subsequent normal event-loop drain as well. If a zero exit
preempts either observation, it is not evidence of ordinary completion.

The runner independently checks both plans and the suite outcome against
the reviewed entry and the case sequence. The suite adds no case to
`E`. A focused diagnostic supplies no admission evidence. M22 also
binds a result crossing between copies to its invocation and checkout.

This establishes completion under the reviewed runner and its hooks.
An empty function can return successfully. Unreturned background work
can escape observation. Whether an assertion detects a particular defect
requires a separate control.

## M26. Which test does the workflow reach?

The references for rounds 284 through 295 name `checks.test.mjs`.
They stopped resolving when M25 introduced an entry point between
the workflow and the file. Keeping the old references preserves the
question that each round asked. Does the workflow still load this test?

A reference resolves through the new entry only when there is one
reviewed test command and that entry directly imports the referenced
file. A mention in a comment or a string is compatible with a program
that never loads the file. A conditional import can be skipped.

Use the first statement of the entry as the witness. Restrict it to
one static import of the exact relative path. A static edge establishes
what the program loads. Only M25 can establish how the cases finished.
