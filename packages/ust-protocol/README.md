<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# UST Protocol — the reference implementation

```
     ▄▀▀▀▀▀▀▀▀▀▀▀▀█▄
    █ ▄▄      ▄▄    █              UST Protocol
  ▄▄▀ ▀▀ ▄▄▄  ▀▀    █              RSS for State
  ▄█▀▀ ▀█▄▀▄▄▀ ▀█▀  █    █▀▄   ▄▄
   ▀█               █▄   █▄ ██▀ █
     █               ▀▄▄  █   ▄█
     █                  ▀▀   █▀
     █▄      ▄              █▀
     ███▄    █    █       ▄█▀
   ▄▀▀  ██▄▄▄█     ▀▄▄▄▄█▀▀
   ▀▀▀▀▀▀▀   ▀▀▀▀▀▀▀▀
```

**Browser: mapped.** This package runs in a browser under its `browser` map, which selects a build implementing SHA-256 and refusing Ed25519 and AES-GCM by name — a browser gets canonicalisation, hashing and shape checking, and performs the signature step itself with `crypto.subtle`.

**Verify machine-readable state without trusting whoever handed it to you.**

> **Two rules this protocol does not trade away.**
> **A minor only ADDS.** Anything that changes the meaning of what an earlier minor already defines is a MAJOR — there is no third option, because an older verifier evaluating under older rules must still be RIGHT about what it evaluated.
> **A verifier never expires.** An older verifier keeps producing correct verdicts about everything it understands; newer material it does not implement is reported as NOT EVALUATED — never as invalid, never silently passed. Whether that reach is enough is the CONSUMER's policy, not the protocol's coercion.
> *Both hold today: a newer minor answers `INDETERMINATE(unsupported_minor)` and a different major `INDETERMINATE(unsupported_major)` — never `INVALID`, which means only "I applied MY rules and they were violated".*

UST (Universal State Transcript) is trust infrastructure for data: a signed, canonical, tamper-evident record of
*state* — some data about the world at a moment — that verifies the same no matter how it reached you (a cache, a
mirror, another agent, a file on disk). TLS secures the pipe; **UST secures the payload**, and the guarantee
travels *with* the data.

`ust-protocol` is the stateless reference base: canonical hashing (JCS), Ed25519 signing, three-tier
verification, privacy commitments, chains, and anchoring. Zero-dependency (`node:crypto`; a WebCrypto/`@noble`
adapter for browsers and Workers — same rules, same results).

> **Release candidate.** The wire format `ust:"1.0"` is stable across all rc's; this package pins its own rc on npm — pin exact versions. Extensively
> red-teamed; multiple external AI reviews folded in structurally; an independent human cryptographic audit is
> pending. Suitable for evaluation and integration testing. Pin exact versions.

## Install

```
npm i ust-protocol@latest
```

## Verify a document

Use the [trust tiers](#trust-tiers) to interpret the result.

```js
import { verify } from 'ust-protocol';

const r = verify(doc);
// { result: 'VALID:LIGHT'|'VALID:HIGH'|'VALID:TOP' | 'INVALID' | 'INDETERMINATE', tier, identity, time, publisher_claimed|publisher, content_hash, ... }
// The verdict CARRIES ITS TIER — a bare 'VALID' is never emitted. Test with isValid(r), not r.result === 'VALID'.
```

- **`VALID:LIGHT`, `VALID:HIGH` or `VALID:TOP`** — the signed contents check out. The tier tells you what else the evidence establishes.
- **`INVALID`** — a check failed. The `error` field identifies the failure.
- **`INDETERMINATE`** — a required claim remains unresolved. A domain name without sufficient evidence is one example.

## Run it end to end — copy this file and it works

```js
// runnable: node this file. No network, no keys to obtain — it makes its own.
import { verify, isValid, contentHash } from 'ust-protocol';
import { generateSigner, signObservation, nowFrame } from '@ust-protocol/web-signer';

const signer = await generateSigner();                       // Ed25519, private key stays in WebCrypto
const { ust_id, time } = nowFrame();
const doc = await signObservation(signer, {
  ust_id, time,
  data: { reading: { kind: 'captured', value: { temp_c: '21.4' } } },   // string-only leaves, verbatim
});

const v = verify(doc);
console.log(v.result, isValid(v), contentHash(doc).slice(0, 20) + '…');   // → VALID:LIGHT true sha256:…

doc.state.data.reading.value.temp_c = '99.9';                 // tamper with one leaf
console.log(verify(doc).result, verify(doc).error);           // → INVALID E-CANON
```

Identity here is the KEY, not a name — `domain_shard` is the signer's own `key_id`, so nothing is claimed that
cannot be checked from the document alone. That is the LIGHT tier being honest about its own reach.


## Mint a trust chain and reach VALID:HIGH — also runnable

```js
// runnable: node this file. Builds a genesis, a key-log, and a document that resolves to VALID:HIGH.
import { buildGenesis, buildKeyLogEntry, buildState, verify, resolveKeys, contentHash } from 'ust-protocol';
import { generateSigner, seal } from '@ust-protocol/web-signer';

const T = { generated_at: '2026-07-30T12:00:00Z', valid_from: '2026-07-30T12:00:00Z', valid_to: '2026-07-30T12:00:00Z' };
const DOMAIN = 'example.com';
const root = await generateSigner();      // the crown — signs the genesis and the key log, nothing else
const op   = await generateSigner();      // the operational key — signs your documents

// 1. the genesis binds the NAME to the root key
const genesis = await seal(buildGenesis(
  { domain_shard: DOMAIN, ust_id: 'ust:20260730.12', key_id: root.key_id, class: 'genesis' },
  T, root.pub, 512), root);

// 2. the key log ADDS the operational key, signed by the root, chained to the genesis
const keylog = [await seal(buildKeyLogEntry(
  { domain_shard: DOMAIN, ust_id: 'ust:20260730.12', key_id: root.key_id },
  T, { op: 'add', pub: op.pub }, contentHash(genesis)), root)];

// The active key map contains the root and operational keys.
console.log(resolveKeys(genesis, keylog).active.size);   // → 2

// 3. a document that CLAIMS the name, signed by the operational key
const doc = await seal(buildState(
  { domain_shard: DOMAIN, ust_id: 'ust:20260730.12', key_id: op.key_id, class: 'observation' },
  T, { reading: { kind: 'captured', value: { temp_c: '21.4' } } }), op);

console.log(verify(doc, { genesis, keylog }).result);    // → INDETERMINATE
console.log(verify(doc, { genesis, keylog, noForkConfirmed: true }).result);  // → INDETERMINATE
console.log(verify(doc, { genesis, keylog, noForkConfirmed: true, acceptConsumerOverride: true }).result);  // → VALID:HIGH
```

**Why only the last call reaches HIGH.** The genesis and key log establish the chain.
`noForkConfirmed` records the consumer's assertion that there is no competing genesis.
`acceptConsumerOverride` tells the verifier to rely on that assertion. The result still reports
`consumer-override` and `independently_verified: false`. Only accept that policy if you have
a separate basis for the assertion. A verified publisher witness can corroborate the name
without an override.

## What it proves — and what it doesn't

A valid signature binds the data to a key. The data itself may be wrong. Check identity before
attributing it to a publisher, and check time before relying on a deadline.

## Trust tiers

For a valid document, read the reported `identity` down the left and `time` across the top.

<!-- ust:verdict-table -->
| Identity / time | `unproven` | `anchored` |
| --- | --- | --- |
| `self-asserted` | `VALID:LIGHT` | `VALID:LIGHT` |
| `corroborated` | `VALID:HIGH` | `VALID:HIGH` |
| `authoritative` | `VALID:HIGH` | `VALID:TOP` |
<!-- /ust:verdict-table -->

A key-form observation can be checked offline. A publisher name needs evidence linking it
to the signing key. A name-form observation on its own can give `INDETERMINATE`. Check for a
consumer override (`independently_verified: false`). An anchor proves the data existed by
a point in time. Stream completeness is a separate range verdict.

## Discover the publisher's evidence

For a domain name, `resolveByDiscovery` can fetch the genesis, key log and witness, then
verify the document using the resolved chain. The result depends on the evidence available.
The example uses three optional connectors. Install the ones needed for your proofs.

```bash
npm i @ust-protocol/ots-verify @ust-protocol/rekor-verify @ust-protocol/rfc6962-verify
```

```js
import { resolveByDiscovery, combineSubstrates } from 'ust-protocol';
import { substrateVerify as ots }   from '@ust-protocol/ots-verify';    // Bitcoin (opt-in)
import { substrateVerify as rekor } from '@ust-protocol/rekor-verify';  // Sigstore Rekor (opt-in)
import { inclusionVerify } from '@ust-protocol/rfc6962-verify';

const { verdict } = await resolveByDiscovery(doc,
  { context: 'data', inclusionVerify },
  { substrateVerify: combineSubstrates([ots, rekor]) });
console.log(verdict.result, verdict.identity?.strength, verdict.time?.strength);
```

- A verified publisher witness showing a single active anchored genesis can support `corroborated`
  identity (§12.1a, formal model F.5a). An independent check for a competing root needs a trusted
  witness or an authenticated name map. Two competing active anchored roots are a fork.
- Inclusion links the document to a root. The substrate connector checks the anchor for that
  root. Inspect `verdict.time` separately from the evidence about the name.
- Discovery applies `isPublicDnsShard` before fetching. For an untrusted destination, also apply
  the DNS and address checks in the `ust-protocol/ssrf` helper, as the CLI does.
- Untrusted bytes go through `verifyJson(raw)` (duplicate-key + admission checks *before* parse), never
  `JSON.parse` → `verify`.

## Create

```js
import { buildState, seal } from 'ust-protocol';

const state = buildState(
  { domain_shard: 'example.com', ust_id: 'ust:20260705.15', key_id, class: 'observation' },
  { generated_at, valid_from, valid_to },
  { reading: { kind: 'captured', value: { temp_c: '21.4' } } }   // string-only leaves, verbatim
);
const doc = seal(state, privateKey, publicKeyB64url);
```

Also: `buildAttestation` (Merkle root over constituents), `buildDerivation` (based-on + seed), `buildGenesis`,
`buildKeyLogEntry`, `buildCheckpoint`, `blindPartition` (privacy commitments). `resolveAuthority` and
`verifyStream` cover HIGH name-authority and TOP completeness.

## Design in one paragraph

Every value is a **string** (numbers stay verbatim — no float drift). Documents are **canonicalized** (JCS,
tightened) before hashing, so the same state always yields the same bytes. Hashing is **domain-separated**; the
`content_hash` is a unique descriptor of the whole document. Signatures use **strict** Ed25519 (non-canonical `S`
rejected). Verification is **fail-closed** and returns one of three honest outcomes — availability is never
confused with failure.

## Spec & conformance

- Specification and a client-side verifier: **https://github.com/thelabmd/UST-Protocol/blob/main/spec/UST-1.0.md**
- This library is validated against a suite of deterministic conformance vectors (the same vectors any
  independent implementation should pass).

## License

Apache-2.0 · © 2026 THE LAB
