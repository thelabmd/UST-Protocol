<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Universal State Transcript ➝ UST Protocol ➝ ust:

[![CI](https://img.shields.io/github/actions/workflow/status/thelabmd/UST-Protocol/ci.yml?branch=main&label=CI)](https://github.com/thelabmd/UST-Protocol/actions) [![conformance](https://img.shields.io/badge/conformance-1083%20checks%20%C2%B7%20143%20vectors%20%C2%B7%204007%20fuzz-brightgreen)](https://github.com/thelabmd/UST-Protocol/actions/workflows/ci.yml)
[![code license](https://img.shields.io/badge/code-Apache--2.0-blue)](./LICENSE)
[![docs license](https://img.shields.io/badge/docs-CC--BY--4.0-blue)](./LICENSE-SPEC)
[![ust-protocol](https://img.shields.io/npm/v/ust-protocol?label=ust-protocol)](https://www.npmjs.com/package/ust-protocol) [![pulls](https://img.shields.io/npm/dt/ust-protocol?label=pulls&color=informational)](https://www.npmjs.com/package/ust-protocol)
[![@ust-protocol/mcp](https://img.shields.io/npm/v/@ust-protocol/mcp?label=@ust-protocol/mcp)](https://www.npmjs.com/package/@ust-protocol/mcp) [![pulls](https://img.shields.io/npm/dt/@ust-protocol/mcp?label=pulls&color=informational)](https://www.npmjs.com/package/@ust-protocol/mcp)
[![@ust-protocol/cli](https://img.shields.io/npm/v/@ust-protocol/cli?label=@ust-protocol/cli)](https://www.npmjs.com/package/@ust-protocol/cli) [![pulls](https://img.shields.io/npm/dt/@ust-protocol/cli?label=pulls&color=informational)](https://www.npmjs.com/package/@ust-protocol/cli)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/status.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/status-light.svg">
  <img alt="UST status: `1.0.0-rc.73` — a release candidate, not a final 1.0. Verify machine-readable state without trusting whoever handed it to you. Multiple external AI reviews incorporated structurally; an independent human cryptographic audit is pending; suitable for evaluation and integration testing. The wire format ust:&quot;1.0&quot; is stable across all release candidates; pin exact versions." src=".github/status-light.svg">
</picture>

> **Status: `1.0.0-rc.73`** — a release candidate, not a final 1.0. External AI reviews are folded in structurally; an independent human cryptographic audit is pending. Suitable for evaluation and integration testing. The wire format `ust:"1.0"` is stable across all rc's — pin exact versions. *(This line mirrors the panel above as plain text, for readers and agents that don't render the image.)*

This page describes the checked-out source. The npm badges show published versions, which can
lag behind it. [How to check a claim](CONTRIBUTING.md#checking-the-readme) explains the difference.

## ●  Thirty seconds

*"Yet another JSON format?"* — yes and no, and both answers are good news.

**Yes.** A transcript is ordinary JSON — on purpose. Reading one needs no
library, no crypto, no new concepts, and there is nothing to adopt:

```js
const doc = await fetch(url).then(r => r.json());
const partitions = doc.state.data  // Each publisher names its own partitions.
```

**No.** The same bytes carry what neither plain JSON nor a signed envelope
gives you — verification is your right, not your duty. The day you need to —

- **ground an agent** — let it *check* its inputs instead of trusting a paste,
  and stop hallucinated "facts" at the door;
- **keep an agent's experience** — task by task, sealed and `prev`-chained, so
  the record is unrewritable even by the agent that wrote it; ours is public:
  [`diarium.md`](diarium.md);
- **join sources by moment** — every transcript sits on one shared UTC axis
  (`ust:20260710.142900`), so readings from publishers that have never heard of
  each other line up into a signed cross-section of the same moment, joinable
  after the fact;
- **chain states** — documents link by content hash (`based_on`), so a
  derivation, a stream, a hand-off to another organization stays one walkable
  lineage, each link signed by its own author under its own key;
- **carry layers of visibility in one state** — the same chain holds open
  values, blinded commitments and encrypted parts: publish the fact now, reveal
  the value when you choose, provably unchanged — priority without disclosure;
- **check precedence** — an independently checked time anchor puts an upper bound on when the data existed.
  Compare that bound with the time of a decision.
- **trace a reading** — verify the signature and check what evidence connects the key to its publisher.
- [**answer an audit, a claim, a post-mortem**](https://github.com/thelabmd/UST-Protocol/issues/79) — replay exactly what was known
  at that moment, and show how strongly it is proven (`VALID:LIGHT → HIGH → TOP`).

The document carries the signed state. A verifier can also use public records to check the publisher's name
and the evidence for time.

## ●  Verify two documents

Open the [verifier](https://verify.ustprotocol.com/) and paste each JSON document in turn.

1. The [LIGHT example](./examples/ust-sample-LIGHT.json) returns `VALID:LIGHT` offline. The signature binds the data to a key.
2. The [Noosphere observation](https://raw.githubusercontent.com/noospheremd/ust-anchors/0e37e0a8f48f51efb9a225b8143d2da941ad8db8/public-proof/transcript.ust.json) returns `VALID:HIGH` when the verifier confirms the link between the key and the name using the publisher’s public records. If the [time proof](https://github.com/noospheremd/ust-anchors/blob/0e37e0a8f48f51efb9a225b8143d2da941ad8db8/public-proof/README.md#L30-L54) verifies, you will also see `time: anchored`.

`VALID:TOP` requires both `identity: authoritative` and `time: anchored`. Noosphere’s own witness log supports `corroborated` identity, so this example stays at HIGH.

For Node, install `ust-protocol` with `npm i ust-protocol`. Run this from the repository root in an ES module.

```js
import { readFileSync } from 'node:fs'
import { verify } from 'ust-protocol'

const doc = JSON.parse(readFileSync('examples/ust-sample-LIGHT.json', 'utf8'))
console.log(verify(doc, { context: 'data' }).result) // → VALID:LIGHT
```

[Change one reading](examples/ust-verify-recipe.md) to see `INVALID`, or [compare the evidence for a name](examples/ust-sample-HIGH-recipe.md).
The [standalone verifier](docs/ust-verify.mjs) checks the LIGHT case. Agents can use [`ust_verify`](https://www.npmjs.com/package/@ust-protocol/mcp).

### If you are an AI agent

If you are asked to verify a UST and you **cannot run a verifier**, the correct answer is **INDETERMINATE — do not guess**. In particular:

- Do **not** compute a plain `SHA-256(text)` and compare it to `hashes.*` — every UST hash is **domain-separated** (`H(tag, canon(...))` with a tag prefix). A naive hash will **never** match a genuine document; a mismatch computed that way is *your* method being wrong, not the document being tampered.
- UST 1.0 has **no expiry rule**. `valid_from == valid_to` is an honest **instant** (a point capture), not "expired." Freshness is not part of `verify`.
- The only verdicts are `VALID:LIGHT → VALID:HIGH → VALID:TOP`, `INVALID`, and `INDETERMINATE(reason)` — and only a **conforming verifier's output** counts. Structure "looking right" proves nothing; a confident verdict from visual inspection is a guess in both directions.
- For an observation, first distinguish the carried key from a claimed domain name. A key-form example can give
  `VALID:LIGHT` offline. An unresolved name gives `INDETERMINATE`, even if the signature checks out.
- Check identity and time separately. An anchored observation with only `corroborated` identity stays at HIGH.
  A consumer assertion carries `independently_verified: false`.
- For the precise semantics of *what a verdict means*, read the **formal model**
  ([`spec/UST-1.0-formal-model.md`](spec/UST-1.0-formal-model.md), non-normative): verification is a
  **measurability test** — the three tiers are three nested σ-algebras (`𝒮_LIGHT ⊆ 𝒮_HIGH ⊆ 𝒮_TOP`), a verdict
  names the finest tier decidable from your information set, `INDETERMINATE` means the needed σ-algebra is not
  in it, and two conforming verifiers agree because the verdict is a total deterministic function of the §14a
  obligations table. If you reason about UST beyond running the verifier, reason from there — not from analogy
  to JWT, JWS, or blockchain receipts.
- What you can reach from your own surface is a rendered report, not a promise: [`SUPPORT.md`](SUPPORT.md) lists
  every capability with its **delivery** (`shipped` · `via` another capability · `core-only`) and its **custody**
  (`open` · `key` · `operator` · `manual` · `sealed`), and CI fails if a line of it disagrees with what the tools
  actually expose. Anything the protocol gives a publisher reaches the agent surface not later than the human one.

## ●  What this is

UST is a small open protocol for **tamper-evident records of state** — some data about the world, at a moment,
signed by whoever observed it. A transcript is a self-contained JSON object: canonical form, domain-separated
hashes, an Ed25519 signature, an explicit time frame, and (optionally) provenance links, privacy commitments and
an anchor proof. **TLS secures the pipe; UST secures the payload** — the guarantee travels *with* the data, so a
transcript verifies the same whether it arrived from the publisher, a cache, a mirror, a file, another agent, or
a chat paste.

A third party can check which key signed the data and whether the signed contents changed.
For a key-form observation this takes one library call offline. Attributing the key to a domain
or proving an upper bound on when the record existed takes additional evidence.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/ust-anatomy.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/ust-anatomy-light.svg">
  <img alt="Anatomy of a UST transcript — a self-contained signed JSON document. Its id says WHO (domain_shard: a name or a self-certifying key-id) and WHEN (ust_id: an address on one shared UTC axis), plus key_id and class. A time frame carries generated_at, valid_from and valid_to. The data holds partitions (captured, computed, blinded or encrypted); one domain-separated hash per partition binds the data to the id and frame. Provenance (based_on, prev, seed) links chains, streams and derivations. An Ed25519 signature travels WITH the data, not the channel. Seal at creation, store anywhere, verify offline in one call — no blockchain; TLS secures the pipe, UST secures the payload, so it verifies the same from a cache, mirror, file or chat paste." src=".github/ust-anatomy-light.svg">
</picture>

## ●  The time coordinate — `ust_id`

Before anything else, a UST is an address on **one shared time axis**. Every transcript carries a frame id,
`ust:YYYYMMDD.HH[MM[SS]]` (UTC): `ust:20260710.14` is an hour frame, `ust:20260710.1429` a minute,
`ust:20260710.142900` a second. This is not metadata — it is part of the document's *identity*, and the
per-partition hashes **bind** it: a signed value cannot be replayed into another hour or re-attributed to
another frame.

> **Update — `ust:` is now a registered URI scheme.** The identifier is no longer a house convention: `ust:`
> is recorded in the IANA URI-scheme registry ([provisional](https://www.iana.org/assignments/uri-schemes/prov/ust)),
> so `ust:20260710.142900` is a first-class address wherever URIs are read.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/ust-time.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/ust-time-light.svg">
  <img alt="One shared time axis — every transcript carries a frame id ust:YYYYMMDD.HH(MM(SS)) in UTC. The hour ust:20260710.14 contains the minute ust:20260710.1429 contains the second ust:20260710.142900: containment is literal string prefixing, so roll-ups are prefix scans and sortable equals streamable. Because every publisher shares the grid by construction, “what was the world doing at 14:29Z?” is a query, not a metaphor — the same coordinate from unrelated publishers means the same moment, joinable after the fact." src=".github/ust-time-light.svg">
</picture>

One coordinate system, shared by every publisher on Earth by construction (UTC), buys things no per-vendor
timestamp field can:

- **"What was the world doing at 14:29Z?" is a query, not a metaphor.** Transcripts from unrelated publishers
  carrying the same coordinate are claims about the *same moment*. Collect them and you hold a signed
  cross-section of the world at `t` — each slice independently verifiable.
- **Correlation without coordination.** Publishers never agree on anything except the grid. Space weather ×
  grid frequency × market state × an agent's decision — joinable *after the fact* by coordinate, across
  organizations that have never heard of each other. Pattern mining over independent signed sources, no shared
  platform required.
- **Containment is literal string prefixing.** A second nests in its minute, the minute in its hour:
  `ust:20260710.14` ⊃ `ust:20260710.1429` ⊃ `ust:20260710.142900`. Roll-ups and drill-downs are prefix scans;
  a parent frame can *attest* its children (attestation + Merkle root over their content hashes), so "the hour"
  becomes a signed aggregate of its seconds — provably complete over a closed range (`verifyStream`).
- **Sortable = streamable.** Fixed-width UTC fields sort lexicographically in time order; a time range is a
  string range. Storage keys, feeds and archives inherit chronology for free.

Honesty holds on this axis too: at LIGHT the coordinate is the publisher's **claimed** frame; a TOP anchor
proves the document existed **by** a real point in time (and `generated_at` may not postdate its own anchor).

## ●  What is a real truth in an agent world?

In an agent world nobody can hand you truth as a boolean. The closest thing to truth an agent can actually *hold* is
**earned confidence** — made of two honest quantities: how much evidence the publisher **staked** (a signature; a name
provably bound to the key; an anchor in real time), and how much of it the verifier could actually **confirm**, here and
now. Not one flattering "yes" — a measured answer to *"how strongly is this proven, to me, at this moment?"*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/ust-tiers.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/ust-tiers-light.svg">
  <img alt="The verdict carries the earned tier. VALID:LIGHT checks signed data under the carried key of a key-form observation. A name claim needs evidence. VALID:HIGH binds the name to the key under the verifier’s policy. Check the identity strength and the basis for any override. VALID:TOP requires both authoritative identity and anchored time. The anchor proves the data existed by a point in time. Stream completeness is a separate range verdict. INVALID means a check failed. INDETERMINATE means a required claim remains unresolved." src=".github/ust-tiers-light.svg">
</picture>

| verdict | what is proven |
|---|---|
| `VALID:LIGHT` | the exact bytes · the signing key · the claimed time frame. Identity is the key itself (a self-certifying `sha256:` shard = key-form `domain_shard`); a name-form `domain_shard` (a real domain) is a domain claim the floor cannot confirm → `INDETERMINATE`, never a bare `VALID:LIGHT`. |
| `VALID:HIGH` | The name is bound to the signing key. A checked publisher witness can support `corroborated` identity. Independent evidence can establish `authoritative` identity. When a consumer accepts its own assertion, the result records `independently_verified: false`. |
| `VALID:TOP` | Requires both `authoritative` identity and `anchored` time. The anchor establishes that the committed data existed **by** a point in time. Stream completeness is a separate **range** verdict (`verifyStream`). |
| `INVALID` | a definite, deterministic failure (specific `E-*` codes) |
| `INDETERMINATE` | a dependency was unreachable, or an optional algorithm is unimplemented — *cannot decide* is never conflated with *forged* |

There is a fourth tier below `LIGHT`, and it is deliberately absent from that table: **`NONE`**. The tier is a
projection over what a document *earned* — `NONE ≺ LIGHT ≺ HIGH ≺ TOP` — and `NONE` is the answer it gives for a
state that does not clear the integrity floor. It ranks a **state**, not a verdict, so it never appears as one:
there is no `INVALID:NONE`, and a refusal carries no tier at all. Nor is it "unknown" — *decided: earned nothing*
and *could not decide* are different answers, and the second is `INDETERMINATE`. Keeping the two apart is what
stops "I could not tell" from being read as "I checked, and there is nothing."

One signal the protocol never emits: **"true."** UST proves *fixation, not truth* — a publisher committed to
these bytes at this time and cannot silently rewrite them. Whether the reading was *correct* is out of scope by
construction; you learn whom to hold accountable and that nothing was tampered.

## ●  Chains and layered shards — one state, graduated visibility

The part that makes UST more than "signed JSON": a single connected state does not have to be one document.
It can be a **chain of independently signed layers**, each a full transcript with its own key, time frame and
provenance — linked by content hashes (`based_on` + a recomputed `seed`), so the **existence, order and lineage
of every layer are publicly provable while each layer's content is disclosed only to whom it is meant for**:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/ust-chain.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/ust-chain-light.svg">
  <img alt="One state, graduated visibility — a single connected state can be a hash-linked chain of independently signed layers. L1 is a public observation anyone verifies. L2 is a blinded commitment: the value is fixed but hidden until reveal, while its existence is public. L3 is an encrypted shard: AEAD ciphertext plus a commitment, so only key holders read and verify it. L4 is a partner’s derived shard under another publisher’s own key — cross-party, provable lineage. Each layer links to the prior by based_on = sha256(content) plus a recomputed seed, so order and lineage are publicly provable. Every layer verifies on its own; trust composes but is never inherited; payloads stay deletable while “existed, in this order” remains provable." src=".github/ust-chain-light.svg">
</picture>

Every partition declares **what it claims** and **who can read it** — two independent axes, both shipped.

*What it claims* (`kind`): **`captured`** — witnessed, the bytes a source returned · **`computed`** — derived from
other values · **`absence`** — a negative observation, *"source S was unreachable"*, *"no alert fired"*, *"the value
did not change"*. An absence carries a `reason`, and it makes a negative machine-distinguishable from a `captured`
partition that came back empty and from the transcript never being published at all — three different facts that a
plain `null` collapses into one. Every partition hashes identically whatever its kind: `absence` is a semantic
label, never a different preimage.

*Who can read it* (`privacy`), and the two are orthogonal — a computed value can be blinded, an absence encrypted:

- **Blinded** (`privacy: "blinded"`): the value is replaced by a frame-bound commitment
  (`H(domain_shard, ust_id, nonce, name, value)`). Publish now, reveal later — and the revealed `{nonce, value}`
  provably reproduces the *original* commitment: it cannot be quietly swapped, moved to another hour, or
  re-attributed to another publisher. Embargoed results, private forecasts, positions, proof-of-priority.
- **Encrypted** (`privacy: "encrypted"`): ciphertext *and* commitment coexist; after decryption the verifier
  checks that the plaintext reproduces the same commitment (`E-COMMIT` on mismatch) — "the ciphertext really
  contains what was publicly committed" is a checked obligation, not a promise.
- **Cross-party derivation**: a partner who receives a layer can sign their own transcript on top
  (`class: "derivation"`, `based_on: [hash]`) under their own key — an auditor later walks the whole chain,
  verifying each available layer independently. Trust composes, but is **never inherited automatically**:
  holding an outer layer does not vouch for the inner ones; each signature is checked on its own.
- **Deletable without breaking the proof**: anchors commit to *hashes*, not contents — sensitive payloads can be
  destroyed later while "this existed, in this order, at this time" remains provable forever (and nothing can be
  forged back under the old hash).

Different consumers hold different depths of the same reality — the public sees L1, a client L1–L2, a partner
L1–L3, an auditor the whole chain — and every one of them can *verify* exactly what they hold. That is the
protocol's real subject: **differentiated, provable access to a shared machine state.**

## ●  Glue, by design

UST is not a silver bullet, and it does not replace anything you run — not your
telemetry, not your signing, not your lineage, not your logs. Each of those tools
does its job well. What none of them defines is a **portable object of state**
that travels *between* them and stays verifiable wherever it lands. That object
is what UST standardizes. The only thing it replaces is the glue code you would
otherwise write yourself.

| you already run | it keeps doing | a transcript adds |
|---|---|---|
| JWS / DSSE | signing any payload | a standard shape for the payload itself: id, time, partitions, provenance, tiers |
| Sigstore / Rekor | keyless signing, transparency log | a Rekor receipt slots in as anchor evidence — the same document, stronger time |
| in-toto / SLSA | build policy & provenance | an SLSA statement rides in a partition; `based_on` links it to its inputs |
| IETF SCITT | registries & receipts | a UST is a ready signed-statement payload; the receipt strengthens the same doc |
| C2PA | media provenance | the machine state *around* the shot — camera, sensors, model, decision — sealed next to it |
| W3C Verifiable Credentials | who the actor is, what they may do | what the actor *observed, computed or did* at `t` — VC certifies the actor, UST fixes the act |
| OpenLineage | dataset/job/run semantics | each run event becomes a signed, portable lineage node — verifiable without the backend |
| OpenTelemetry + SIEM | mass telemetry, search, alerting | the few checkpoints you must *prove* get sealed as transcripts; the rest stays telemetry |
| CloudTrail + Object Lock | managed audit & retention | seal **at the source** — the document stays provable outside the origin cloud |
| IPFS + OpenTimestamps | content addressing, proof-of-existence | one object that carries the address, the time, the signer and the verdict together |

The glue this replaces — what a comparable assembly looks like written by hand:

```
app schema + signing envelope + custom canonicalization + key-rotation DB
  + provenance graph + timestamping + WORM store + commitment conventions
  + custom verifier + custom trust semantics
```

With UST:

```
UST transcript + key custody of your choice
  (+ optional discovery, + optional anchor, + optional storage of your choice)
```

If you need exactly one of those jobs, use that tool alone — you may not need
UST at all. UST earns its place the moment state has to cross a **boundary** —
between tools, between organizations, between clouds, or across time — and
still prove itself on the other side.

> Tools sign files, log events, timestamp hashes, record lineage.
> **A UST carries the state between them — portable, layered, verifiable on arrival.**

## ●  Build with it

Install `npm i @ust-protocol/web-signer ust-protocol`. Run this ES module to create a
key-form observation and verify it locally.

```js
import { generateSigner, signObservation, nowFrame } from '@ust-protocol/web-signer';
import { verify } from 'ust-protocol';
const s = await generateSigner();                              // Ed25519, non-extractable
const { ust_id, time } = nowFrame();                           // instant capture frame
const doc = await signObservation(s, { ust_id, time, data: { capture: { kind: 'captured', value: { text: 'exact bytes' } } } });
console.log(verify(doc, { context: 'data' }).result);          // → VALID:LIGHT
```

**Running a stream, not a document?** `ust-protocol` is stateless on purpose — it verifies what you hand it and
holds nothing between calls. State over time lives one layer up, in
[`@ust-protocol/operator`](https://www.npmjs.com/package/@ust-protocol/operator): prev-chains per tier, key logs,
hour checkpoints with observed interval bounds, anchor batches, and composition above the structural bounds
(`sealTree` seals any N by nesting at breadth 64 — an hour at second resolution is 57 nodes and one root).

That layer exists so operators can differ WITHOUT the protocol changing. Every operator has its own storage,
cadence and infrastructure; if that variance has nowhere to live, it arrives here as a request to extend the base.
The base stays small; the layer absorbs the difference.

```bash
npm i @ust-protocol/operator
```

Working on the protocol itself? `npm install && npm test` runs the conformance suite (spec == package == vectors) —
see [`CONTRIBUTING.md`](CONTRIBUTING.md).

**The most useful thing you can do here is disagree with us.** Three open issues cannot be closed from the inside,
because in each of them we would be checking our own work: [#113](https://github.com/thelabmd/UST-Protocol/issues/113)
regrade the CI gates independently, [#83](https://github.com/thelabmd/UST-Protocol/issues/83) read the formal model
as an expert, [#34](https://github.com/thelabmd/UST-Protocol/issues/34) write a third implementation clean-room from
the spec. Two implementations already agree byte-for-byte and both were written here — a blind spot through both is
invisible. See *What we cannot do for ourselves* in [`CONTRIBUTING.md`](CONTRIBUTING.md#what-we-cannot-do-for-ourselves).

Want an agent to keep a memory it cannot rewrite afterwards? `npm i -D diarium` — a closed task becomes a sealed,
`prev`-chained entry ([`packages/diarium`](packages/diarium)).

## ●  The `ust` CLI

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/ust-cli.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/ust-cli-light.svg">
  <img alt="The ust CLI. Install with npm i -g @ust-protocol/cli. The 14 subcommands in the current checkout are verify &lt;file|-&gt; (verify a transcript — exit 0 = VALID, 1 = INVALID, 2 = INDETERMINATE), canon &lt;file|-&gt; (print canonical bytes + hash — diff another language's implementation against this), stream &lt;frames…&gt; (a verdict about a RANGE, not one document: chain · forks · completeness (--checkpoint is what makes completeness answerable at all)), forkchoice &lt;docs…&gt; (pick the CANONICAL document among candidates for ONE ust_id — the anchor decides, never the candidates themselves), discovery &lt;domain&gt; (probe a domain's serving surface and report an honest verdict — any infrastructure), names &lt;dir|file…&gt; (point the NAME rule at YOUR OWN published set: an artifact either IS a document of this protocol or does not wear its name (offline; F.5t)), genesis --domain &lt;d&gt; (run the HIGH genesis ceremony (add --publish cf for one-click serving)), key add --domain &lt;d&gt; --root &lt;enc&gt; --role &lt;data|issuance&gt; (ADD a key BESIDE the current one (never replaces it)), rotate --domain &lt;d&gt; --root &lt;enc&gt; (APPEND a key rotation to the served log (never re-mints — documents signed by the old key stay valid)), cadence --domain &lt;d&gt; --root &lt;enc&gt; --seconds &lt;n&gt; --effective-from &lt;slot&gt; ( DECLARE the signed grid your stream follows — what completeness is measured against), reroot --domain &lt;d&gt; --ca-key &lt;enc&gt; (RE-ROOT onto a new genesis, crossing EVERY genesis-rooted structure you run — key-log, authority chain, witness log (the NAME), cadence. Writes artifacts; publishes nothing. Your writer must cross the last axis itself.), publish &lt;cf|self&gt; --domain &lt;d&gt; --genesis &lt;f&gt; (serve an existing genesis: cf deploys the adapter, self writes the four artifacts for YOUR stack (asked if omitted)), mirror &lt;domain&gt; (publish and attest a SECOND-vendor copy, so your identity does not rest on one provider), witness rekor --domain &lt;d&gt; (log the genesis in a public transparency log, so a second published history cannot go unnoticed)." src=".github/ust-cli-light.svg">
</picture>

```bash
npm i -g @ust-protocol/cli    # installs the `ust` command
ust verify doc.json           # exit 0 = VALID, 1 = INVALID, 2 = INDETERMINATE
                              # checks discovery for a name unless you pass --offline
ust canon  doc.json           # canonical bytes + hash — diff any other-language implementation against this
ust genesis --domain example.org --profile silver --dns cf-api   # the HIGH name-binding ceremony
ust witness rekor --domain example.org --deploy                  # log the genesis to Sigstore Rekor + serve the witness
```

One entrypoint; the planned Go binary reproduces this exact surface. The ceremony self-verifies its outputs
(fail-closed) and upserts the `_ust` DNS TXT with a DNS-over-HTTPS readback. Witness anchors are cross-checked
against their substrate (Bitcoin via `@ust-protocol/ots-verify`, Rekor via `@ust-protocol/rekor-verify` —
opt-in plugins; the core verifier embeds no blockchain).

## ●  What it proves — and what it doesn't

A valid signature binds the data to a key. The reading itself can still be wrong.
Check the identity evidence before attributing it to a publisher. Check the time evidence
before relying on a deadline. An anchor proves an upper bound on when the data existed.

The precise semantics of every verdict — verification as a measurability test over three nested σ-algebras —
is the **formal model**: [`spec/UST-1.0-formal-model.md`](spec/UST-1.0-formal-model.md) (non-normative).

## ●  Stability of assurance tiers

Not every rung is equally settled. The `STABILITY` export is the machine-readable map:

| tier / rung | status |
|---|---|
| `LIGHT`, `HIGH` | **stable** — three independent adversarial audit rounds left them intact |
| `corroborated` freshness | experimental-usable |
| `attested` freshness | **experimental extension** — the STABLE verifier does not emit it |

`attested` (independent anti-equivocation over a checkpoint) is being re-based on a closed verification kernel
(mandatory append-only consistency proof, scope-bound pinning, one shared node/browser core). Until those ship
gates pass, `deriveCheckpointFreshness` caps a would-be `attested` result at `corroborated` and names the withheld
rung (`attested_withheld: "experimental-gate"`); the top rung is reachable only with an explicit
`allowExperimentalAttested: true` opt-in. This keeps the whole protocol from inheriting the youngest layer's risk.

**What a future version does to the one you pinned:** nothing. A minor only ADDS, so an older verifier keeps
producing correct verdicts about everything it understands, and reports newer material it does not implement as
NOT EVALUATED — `INDETERMINATE(unsupported_minor)`, never `INVALID`. Whether that reach is enough for your
purpose is your policy, not the protocol's coercion. Spec [§19](spec/UST-1.0.md) states both rules normatively.

## ●  Layout

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/ust-map.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/ust-map-light.svg">
  <img alt="Repository map. spec/ holds the normative UST-1.0.md plus a measure-theoretic formal model. vectors/ holds language-neutral conformance vectors and a byte corpus — the cross-implementation arbiter. packages/ holds ust-protocol (the zero-dep reference verifier + producer), ust-cli (the ust command: verify, canon, the HIGH genesis ceremony, witness), ust-mcp (an MCP server so agents verify natively), ust-light (a byte-identical minimal subset), ust-operator is the stateful layer above the stateless base; ust-web-signer (WebCrypto browser signing with non-extractable keys), ust-ots-verify / ust-rekor-verify (opt-in Bitcoin/OTS and Sigstore Rekor anchor substrates) and ust-rfc6962-verify (the RFC 6962 membership construction, the other anchor axis), and diarium (agent memory as a verifiable stream — a product built on the protocol). docs/ is the client-side web verifier plus zero-dependency single-file verifiers. tools/ are the drift gates that keep spec = code = vectors = README = these panels in sync." src=".github/ust-map-light.svg">
</picture>

| Path | What |
|------|------|
| `spec/UST-1.0.md` | the specification (normative) |
| `spec/UST-1.0-formal-model.md` | a measure-theoretic semantics (non-normative appendix) |
| `PORTING.md` | porting UST to another language — the narrowed value model, the vector arbiter, the crypto boundary |
| `vectors/` | deterministic conformance vectors — any implementation should pass them (the cross-language canon arbiter) |
| `packages/ust-protocol/` | the stateless reference verifier + producer ([npm](https://www.npmjs.com/package/ust-protocol)) |
| `packages/ust-mcp/` | an MCP server exposing UST to agents ([npm](https://www.npmjs.com/package/@ust-protocol/mcp)) |
| `packages/ust-operator/` | the stateful operator layer — chains, key logs, checkpoints, composition above the structural bounds ([npm](https://www.npmjs.com/package/@ust-protocol/operator)) |
| `packages/ust-web-signer/` | WebCrypto browser signer ([npm](https://www.npmjs.com/package/@ust-protocol/web-signer)) |
| `packages/ust-cli/` | the `ust` command — verify / canon / the HIGH genesis ceremony / witness ([npm](https://www.npmjs.com/package/@ust-protocol/cli)) |
| `packages/ust-light/` | the zero-dependency LIGHT floor — a byte-identical minimal subset ([npm](https://www.npmjs.com/package/ust-light)) |
| `packages/ust-ots-verify/` | opt-in Bitcoin (OpenTimestamps) anchor-substrate plugin ([npm](https://www.npmjs.com/package/@ust-protocol/ots-verify)) |
| `packages/ust-rekor-verify/` | opt-in Sigstore Rekor anchor-substrate plugin ([npm](https://www.npmjs.com/package/@ust-protocol/rekor-verify)) |
| `packages/ust-rfc6962-verify/` | opt-in RFC 6962 anchor-CONSTRUCTION plugin — membership in a root, the axis a substrate does not answer ([npm](https://www.npmjs.com/package/@ust-protocol/rfc6962-verify)) |
| `packages/diarium/` | agent memory as a verifiable stream — a task closes, the agent writes what it learned, sealed and `prev`-chained ([npm](https://www.npmjs.com/package/diarium)) |
| `extension/` | "Make it UST" — a demo Chrome extension: sign by selection, verify by selection (LIGHT) |
| `docs/` | the [web verifier](https://verify.ustprotocol.com/) (client-side, GitHub Pages) + `ust-verify.mjs`, a zero-dependency verifier + `llms.txt` |
| `SUPPORT.md` | what every surface actually supports — generated from the declarations the parity gate verifies against live probes, never hand-kept |
| `examples/` | key-form LIGHT, unresolved names, changed values and a [worked HIGH example](examples/ust-sample-HIGH-recipe.md) |

## ●  License

**Code: Apache-2.0.** **Specification text: CC BY 4.0.** Source code (`packages/**`, tooling) is licensed under
the Apache License 2.0 (`LICENSE`); the specification and documentation prose (`spec/**` and other `.md` docs)
under Creative Commons Attribution 4.0 International (`LICENSE-SPEC`). The names *UST* / *Universal State
Transcript* and the *UST-compatible* claim: see [`TRADEMARK.md`](TRADEMARK.md). How changes are made:
[`GOVERNANCE.md`](GOVERNANCE.md).

© 2026 THE LAB
