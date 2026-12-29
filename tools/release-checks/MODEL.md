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
