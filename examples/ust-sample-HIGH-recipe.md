<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# What establishes a name at HIGH?

A signed observation that claims a domain needs evidence connecting that name to the signing key.
First try a published example, then use an offline pair to see what the verifier can infer at each step.

## A published observation

Paste the [Noosphere transcript](https://raw.githubusercontent.com/noospheremd/ust-anchors/0e37e0a8f48f51efb9a225b8143d2da941ad8db8/public-proof/transcript.ust.json) into the [web verifier](https://verify.ustprotocol.com/) with the extra fields empty.
It is an observation at `ust:20260829.120000`. The signed document is fixed at the linked revision.
The publisher’s discovery records and the services used to check Bitcoin are live inputs.

With the publisher’s genesis, key log and a verified witness showing a single active anchored genesis,
the result is `VALID:HIGH` with `identity.strength` equal to `corroborated`. This is the publisher’s own list.
It cannot independently establish that no competing root exists. Without sufficient name evidence the
result can be `INDETERMINATE`.

The [inclusion path and time proof](https://github.com/noospheremd/ust-anchors/blob/0e37e0a8f48f51efb9a225b8143d2da941ad8db8/public-proof/README.md#L30-L54) connect this observation to Bitcoin block 964576.
A successful time check gives `time.strength` equal to `anchored`. The example stays at HIGH.
If the time sources are unavailable it can still reach HIGH with `unproven` time.
The [CLI instructions](https://github.com/thelabmd/UST-Protocol/tree/main/packages/ust-cli#the-tier-ladder-what-verify-can-prove)
list the optional connectors. With the same evidence, the published CLI `1.0.0-rc.106`
left the document time `unproven`. The local `1.0.0-rc.108` build passed the inclusion
connector through to verification and reported `anchored`. Check the time line in your own result.

## An offline comparison

The [observation](./ust-sample-HIGH.json) and [genesis](./ust-sample-HIGH-genesis.json) use
`observatory.example`. The last call models a consumer who already checked for a competing root
outside this verification. Only use that policy when you have a separate basis for the assertion.

Install `ust-protocol` with `npm i ust-protocol`. Run this as an ES module from the repository root.

```js
import { readFileSync } from 'node:fs'
import { verify } from 'ust-protocol'

const read = name => JSON.parse(readFileSync('examples/' + name, 'utf8'))
const doc = read('ust-sample-HIGH.json')
const genesis = read('ust-sample-HIGH-genesis.json')
for (const options of [
  {},
  { genesis },
  { genesis, noForkConfirmed: true },
  { genesis, noForkConfirmed: true, acceptConsumerOverride: true }
]) {
  const { result, identity } = verify(doc, { context: 'data', ...options })
  console.log(result, identity.strength, identity.independently_verified ?? '-')
}
```

Expected output

```text
INDETERMINATE self-asserted -
INDETERMINATE self-asserted -
INDETERMINATE consumer-override false
VALID:HIGH consumer-override false
```

The genesis supplies a starting point for the key chain. The third call records the consumer’s assertion.
The fourth accepts that assertion for this verification. Both carry `independently_verified: false`.

## What would change the verdict to TOP?

For a valid document the [tier rule](../spec/UST-1.0.md) requires both authoritative identity and anchored time.
An independent name map or accepted external witness can establish authority. A consumer can also choose to
trust its own determination. In that case the result still records the override, as the
[measured TOP example](https://github.com/thelabmd/UST-Protocol/issues/82#issuecomment-5306287456) illustrates. Stream completeness is a separate range question.

[Return to the offline LIGHT example](./ust-verify-recipe.md).
