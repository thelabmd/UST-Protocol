<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# What a release check can establish

The [release policy](../../CHANGELOG.md#release-policy) governs the workspace. These rules describe evidence
about a package at the time of a check. They make no change to the UST wire format.

## M1. Registry observations

For each workspace package let `v` be its version and `V` the set of published versions. An exact lookup
and the version list must agree. Membership gives **published**, confirmed absence gives **pending**.
If both the package and the version return a confirmed absence, this is a first publication.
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
catalogue. Only a confirmed absence can authorize a new publication. An existing version can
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
