<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Verify one reading offline

[Open the signed observation](./ust-sample-LIGHT.json). Its `domain_shard` is the signing key’s identifier.
This is the `doc` from the [`partition-kind-captured-admitted` conformance vector](../vectors/conformance-vectors.json).
The single captured value is the string `"0"`. Reading it takes only a JSON parser. Checking it takes a verifier.

## Three outcomes from one command

Install `ust-protocol` with `npm i ust-protocol`. From the repository root, run the following as an ES module.
All three calls use only the supplied document. No network request or signing key is needed.

```js
import { readFileSync } from 'node:fs'
import { verify } from 'ust-protocol'

const read = name => JSON.parse(readFileSync('examples/' + name, 'utf8'))
const original = read('ust-sample-LIGHT.json')
const changed = structuredClone(original)
changed.state.data.d.value.v = '1'
const named = read('ust-sample.json')

for (const doc of [original, changed, named]) {
  const result = verify(doc, { context: 'data' })
  console.log(result.result, result.identity?.strength ?? '-')
}
```

Expected output

```text
VALID:LIGHT self-asserted
INVALID -
INDETERMINATE self-asserted
```

The first line confirms the signed data and the key. The time frame is the signer’s claim.
The second changes exactly one value while retaining the original hashes and signature.
The third uses [a different observation](./ust-sample.json) that claims a domain name.
The document alone cannot establish that name. See [the HIGH recipe](./ust-sample-HIGH-recipe.md)
for the evidence a verifier needs.

## What to check in an implementation

1. Read the [wire format and canonicalization rules](../spec/UST-1.0.md). For this observation the signed
   content is the canonical encoding of `{ ust, state }`. Formatting of the surrounding JSON can change.
2. Check the partition names in `state.data` and `state.hashes`. For this captured partition the hash binds
   `domain_shard`, `ust_id`, the partition name `d` and its value. Use the protocol’s domain-separated hashes.
3. Check the signature against the carried public key and derive its identifier as specified. For this LIGHT
   observation, `domain_shard`, `state.id.key_id` and `sig.key_id` agree.
4. Interpret the result in context. A valid signature alone cannot establish a domain name or an independent
   upper bound on the time the data existed. The [full verification procedure](../spec/UST-1.0.md) governs
   other document classes, partition types and evidence.
