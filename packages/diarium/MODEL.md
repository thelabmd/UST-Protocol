<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# A model of a portable diary

This is the application model for [Diarium](./README.md). It uses the UST
[formal model](https://github.com/thelabmd/UST-Protocol/blob/main/spec/UST-1.0-formal-model.md)
F.1 (partitions), F.2 (recorded observation versus reality) and F.9.4 (offline verification).
The [profile](./SPEC.md) states the implementation requirements. The UST wire format is unchanged.

## M1. Project rules and text

Let R be the project rules, b the trimmed body and u(b) its length in UTF-16 code units.
The limit L(R) is infinity when the directive is absent, its positive safe integer when
present exactly once and well formed, and undefined otherwise.

A write requires nonblank R, a defined L(R) and 0 < u(b) ≤ L(R).
Empty rules and nonblank rules without a cap therefore have different outcomes.
For fixed R and b, adding metadata cannot change this inequality. The UST document
size limit is a separate predicate on the entire record.

## M2. A policy over partial records

Let F be the set of fields defined in S2, extended by one path per named application partition.
Let A ⊆ F be the **supplied** paths after merging the file and flags. The two inputs must
have disjoint domains. The effective policy p uses an explicit path first, then the project
fallback, then optional. Let Q be its required paths and D its disabled paths.

Field admission is exactly Q ⊆ A and A ∩ D = ∅, with each supplied value valid for its path.
Necessity follows by taking a missing required field or a present disabled field as a witness.
For sufficiency, every remaining path is optional, present and required, or absent and
disabled. No value has to be manufactured or silently discarded. The six cases for one
path form a truth table that can be checked independently for every path.

## M3. Disjoint partitions

For admitted input let G be the nonempty standard groups and N the names of supplied
application partitions. Define E(A) by wrapping the entry, each group and each named value
once, with kind `captured`. S3 requires pairwise disjoint names. Thus

    keys(data) = keys(hashes) = {entry} ⊎ G ⊎ N
    |data| = 1 + |G| + |N|

Projecting each value back out recovers the original primary task and note, each supplied
standard field and every custom value. Dropping or overwriting a partition breaks this
left inverse. With no additions, E produces the original one-partition layout. A bound on
the number of partitions applies to the sum, including the entry.

## M4. Time and references

A pending event is absent, a manual report at r, or a tracker observation (s,c).
The task projection emits respectively no time, `reported_at = r`, or
`(closed_via, closed_at) = (s,c)`. These alternatives are disjoint. The writer supplies
its own time w separately. No inference c = w or c = r follows. In particular a link
to an issue supplies neither an event nor a closure time.

For one tracker let t(x) be the instant of timestamp x in UTC. Given a cursor c and a
batch B, the new events are {x ∈ B | t(x) > t(c)}. Advance to their latest instant,
keeping the original timestamp spelling. Offsets and fractional precision make string
ordering of unconverted timestamps insufficient. Replaying a batch returns no new events.

## M5. Author and signer

Let a(d) be the partial author declaration of a document d. Let k(d) be the signing key
identity obtained after successful LIGHT verification. Two entries written with one key
can have a(d₁) ≠ a(d₂) and k(d₁) = k(d₂). Thus no function of the key alone can recover
the declared author across all stores. Omitting the declaration leaves it unknown.
Verification binds the recorded claim. It gives no independent observation of the author.

## M6. Local append and handoff

For a single writer, an admissible store is empty or consists of verified observations
with captured diary text in one path through every file. Its first record has no `prev` and each successor names the content
hash of its predecessor. A successful append preserves that prefix, adds one verified
document pointing to the head (or a genesis) and then removes the matching pending event.
A rejected input leaves the signed files and pending event unchanged.

The path determines the order independently of filenames. Copying the files preserves the
path and signatures. Verification of links alone is insufficient because changing a signature
need not change the signed content. Conversely an independently valid file can still be an
orphan. Both checks are necessary. This model assumes serialized writes and does not
guarantee that a supplied copy includes the latest head or that a filesystem operation survived
a crash. Retain a previously observed head to check for rollback.

For the UST project the diary and closing report are two projections of that path. Both
quote the same text and identify its content hash. Only the diary presents the model and
role alongside the text. A new policy cannot retroactively add them to old records.
