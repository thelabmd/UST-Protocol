<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# UST Protocol — the reference CLI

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

**Browser: node-only.** This package does **not** run in a browser, and that is a decision rather than an omission. See `ust:browser.why` in its `package.json` for the reason, and UST-Protocol#148 for what a browser can and cannot reach without it.

**Verify machine-readable state without trusting whoever handed it to you.**

> **Two rules this protocol does not trade away.**
> **A minor only ADDS.** Anything that changes the meaning of what an earlier minor already defines is a MAJOR — there is no third option, because an older verifier evaluating under older rules must still be RIGHT about what it evaluated.
> **A verifier never expires.** An older verifier keeps producing correct verdicts about everything it understands; newer material it does not implement is reported as NOT EVALUATED — never as invalid, never silently passed. Whether that reach is enough is the CONSUMER's policy, not the protocol's coercion.
> *Both hold today: a newer minor answers `INDETERMINATE(unsupported_minor)` and a different major `INDETERMINATE(unsupported_major)` — never `INVALID`, which means only "I applied MY rules and they were violated".*

UST (Universal State Transcript) is trust infrastructure for data: a signed, canonical, tamper-evident record of
*state* — some data about the world at a moment — that verifies the same no matter how it reached you: a cache, a
mirror, another agent, a file on a stick. TLS secures the pipe; **UST secures the payload**, so the guarantee
travels *with* the data instead of with the connection.

`ust` is the reference implementation: one command that reads those records and answers with a **verdict**, plus
the tools to become a publisher of them yourself. A second, independent implementation is PLANNED and does not exist yet; it is meant to reproduce this same surface, so `ust` would be one
static, language-agnostic tool.

## What it proves — and what it doesn't

UST proves **fixation, not truth**: *this publisher committed to this data, at this moment, unchanged.* It does
not prove the data is *correct* — a publisher can sign a wrong reading and the signature will be perfectly valid.
What you learn is **whom to hold accountable** and **that nothing was altered on the way**. That is a real,
bounded guarantee rather than an oracle of truth, and the CLI is careful never to claim more than it checked.

## What you can do with it

| | |
|---|---|
| **Read and judge** | Point it at a document and get `VALID:<tier>` / `INVALID` / `INDETERMINATE` — never a bare "ok". Print canonical bytes to compare another language's implementation. Judge a whole RANGE of documents at once — chain, forks, completeness. When two documents claim the same moment, decide which is canonical. **None of this touches anything.** |
| **Become a publisher** | Run the ceremony that binds your domain to a key, add and retire keys as your operation changes, and declare the grid your stream follows. **Needs your root key**, and the tool never emits an artifact it has not verified first. |
| **Serve what you published** | Deploy the serving surface on your own stack or one-click on Cloudflare, mirror it to a second vendor so your identity does not rest on one provider, and log it in a public transparency log. **This writes to the world.** |

## Why run it at all

A verification result tells you which claims the evidence supports. A key-form observation can
verify offline. A domain name also needs evidence linking the publisher to the signing key.
An independent time anchor bounds when the signed data existed. Check both the identity and
time lines alongside the verdict.

```bash
npx -y @ust-protocol/cli                 # run it, no install — the command surface
npx -y @ust-protocol/cli verify doc.json # verify something straight away
```

Install it permanently if you use it often:

```bash
npm i -g @ust-protocol/cli               # installs the `ust` command
ust                                      # same surface, shorter to type
```

> `npm i -g` writes into node's global prefix, and on a stock macOS or Linux node that directory belongs to root —
> the install then fails with `EACCES: permission denied`. Do **not** fix it with `sudo`: packages installed as root
> leave files your user cannot update later. Point the prefix at your own home once instead —
> `npm config set prefix ~/.npm-global` and add `~/.npm-global/bin` to your `PATH` — or just keep using `npx`, which
> needs no install at all.

## Commands

Three groups, by what a command DOES TO YOU — the same order the tool prints on its first screen.
The tool shows the protocol version there, derived from the core; this page deliberately does not, because a
version typed into a README is a claim that goes stale in silence.

### READ & VERDICT — safe, touches nothing

| command | what it does |
|---|---|
| `ust verify <file\|->` | Check a transcript (blob, base64 or JSON). The result carries the tier on success. **exit 0 = VALID, 1 = INVALID, 2 = INDETERMINATE**. Use `--offline` to disable discovery. |
| `ust sign <data.json> --key <f> --ust-id <ust:…>` | turn YOUR data into a signed transcript. Privacy is declared PER PARTITION in the data, exactly as the wire carries it — `"privacy":"blinded"` or `"encrypted"` beside `kind`. A private partition makes `--disclosures-out` **mandatory**: the nonce is generated here, so a tool that keeps it would leave you holding a commitment you can never open. Add `--aead-keys` for `encrypted` — this tool does not invent a key you cannot rotate (spec §10 leaves key management to you — `§` throughout this file means a section of [`spec/UST-1.0.md`](https://github.com/thelabmd/UST-Protocol/blob/main/spec/UST-1.0.md)). |
| `ust explain <file\|->` | the LADDER, not the verdict: where the document sits, and for every input the verifier did not receive, **who may supply it** — the publisher (by publishing an artifact this verifier then checks itself) or the consumer only. Makes **no network call**: an absent input is reported absent, never fetched. Grants nothing — the verdict shown is the one `ust verify` returns for the same inputs |
| `ust verify <doc> --offline --genesis <f> --keylog <f,f…> [--no-fork-confirmed]` | Supply the chain locally. The flag records a consumer assertion. On its own it cannot establish HIGH. |
| `ust stream <frames…> [--genesis <f>] [--checkpoint <f>]` | a verdict about a RANGE, not one document — chain · forks · **completeness** (a stream property, never a single document's) |
| `ust canon <file\|->` | print canonical bytes + hash — diff any other-language implementation against this |
| `ust forkchoice <docs…>` | pick the CANONICAL document among candidates for ONE `ust_id` — canonical means anchor-included, so the choice is decided outside the candidates themselves |
| `ust discovery <domain> [--mirror url,url] [--expect sha256:…]` | probe a domain's serving surface and report an honest verdict — on ANY infrastructure |
| `ust names <dir\|file…>` | point the NAME rule at **your own** published set: an artifact either IS a document of this protocol or does not wear its name. Offline. Reports four outcomes — examining nothing is not a pass |

### CEREMONY — touches your identity, needs the root key

| command | what it does |
|---|---|
| `ust genesis --domain <d>` | run the HIGH genesis ceremony (interactive; see the road below) |
| `ust key add --domain <d> --root <enc> --role <data\|issuance>` | ADD a key BESIDE the current one — never replaces it. The ROLE is fixed at genesis and is a partition of the active set, not a label the entry chooses |
| `ust rotate --domain <d> --root <enc>` | APPEND a key rotation to the served log. Never re-mints: documents signed by the old key stay valid, because succession is STATED in the log rather than inferred |
| `ust cadence --domain <d> --root <enc> --seconds <n> --effective-from <slot>` | DECLARE the signed grid your stream follows — what a completeness verdict is measured against, signed rather than assumed |
| `ust reroot --domain <d> --ca-key <enc>` | RE-ROOT onto a new genesis. A re-rooting is a CROSSING, not an event: every structure rooted in your genesis hash — key-log, authority chain, witness log (the NAME), cadence log — must cross separately, and what must cross is READ from your served identity rather than asked. Writes artifacts to a directory and publishes nothing; the one axis it cannot cross is your running writer, which it names |

### PUBLISH — writes to the world

| command | what it does |
|---|---|
| `ust publish cf --domain <d> --genesis <f> [--auth wrangler] [--flip-proxy]` | deploy the Cloudflare serving adapter for an existing genesis |
| `ust mirror <domain> [--publish gh --repo o/r]` | publish and attest a SECOND-vendor copy, so your identity does not rest on one provider |
| `ust witness rekor --domain <d> [--deploy]` | log the genesis to Sigstore Rekor (a fast, independent witness substrate) and, with `--deploy`, serve/refresh `/.well-known/ust-witness` |

### Key operations are ROOT-only

`key add`, `rotate` and `cadence` all take `--root`: they are signed by the crown, never by the warm key they
govern. A self-authorized succession would let a compromised key name its own successor, so the protocol removed
that path rather than guard it — `rotate` as a *key-log op* does not exist, and `ust rotate` appends a rotation
that the ROOT states.

## The tier ladder (what verify can prove)

```
LIGHT  — a key-form observation checks out under the key it carries
HIGH   — the evidence binds the name to the key under the verifier's policy
TOP    — authoritative identity and anchored time for this document
```

**Completeness is a separate RANGE verdict** (`ust stream` over frames + a covering checkpoint) — `VALID:TOP` speaks about a document's anchored time, never about a stream being complete.

By default `ust verify slot.json` tries to discover the publisher's genesis, key log and witness.
A verified publisher witness can give `VALID:HIGH` with `corroborated` identity. The publisher's
own list cannot independently rule out a competing root. A name with insufficient evidence
can return `INDETERMINATE`, even when the signature checks out.

The CLI detects installed connectors. For a Bitcoin timestamp with an RFC 6962 inclusion path,
use a CLI build with inclusion support and install `@ust-protocol/ots-verify` and `@ust-protocol/rfc6962-verify`.
The [published observation recipe](https://github.com/thelabmd/UST-Protocol/blob/main/examples/ust-sample-HIGH-recipe.md)
documents the versions tested.
The Rekor connector is `@ust-protocol/rekor-verify`. Check the reported time separately.
A verified timestamp with corroborated identity still gives HIGH.

For an offline check, supply the publisher's chain and any independent witness evidence
and trust roots you have. Passing `--no-fork-confirmed` alone does not accept a consumer
override. The library separates the assertion from the decision to trust it.

```bash
ust verify slot.json --offline --genesis ust-genesis --keylog ust-keylog-0
```

## `ust genesis` — the ceremony road

```
  1/5 🔑 ROOT key          the crown of your name — signs ONLY genesis & rotations; stays cold
  2/5 📜 genesis + key-log identity is born; a WARM operational key is added for daily signing
  3/5 🌐 DNS binding       _ust.<domain> TXT carries the genesis hash — tamper-evident, outside HTTP
  4/5 📡 serving + gate    https://<domain>/.well-known/ust-genesis serves EXACTLY these bytes
                           (checked fail-closed, with propagation retries)
  5/5 ⚓ witness / anchor  PREPARED at ceremony time — executed for real by `ust witness rekor`
                           (+ your Bitcoin/OTS stamp); the CLI never claims a stage it did not run
```

The ceremony is **interactive**: it prints this map at every step, explains each human moment (what the passphrase protects, what each file is), and ends with a summary — identity, custody table, tier ladder, next moves.

### Two roads, one contract

The serving contract is infrastructure-agnostic (properties, not vendors). The ceremony asks which road you want — or preselect with flags:

- **By hand on YOUR infra** (default) — exact instructions for any DNS panel and any web stack (static host, nginx, corporate cloud). The CLI then verifies fail-closed: DoH readback for the TXT, live content-hash match for the well-known.
- **Cloudflare one-click** (`--dns cf-api --publish cf --auth wrangler`) — the combined minimal-credential flow:
  1. `npx wrangler login --scopes account:read user:read workers_scripts:write workers_routes:write zone:read` — browser OAuth, **5 scopes, not wrangler's default 28**
  2. a **DNS-only** API token (the CLI prints a prefilled creation link; ~1 h TTL recommended, revoke after)
  3. the worker embeds your genesis (no bucket, no origin), the route serves `/.well-known/ust-genesis`, the edge cache key is the **path** — unknown `?query` params can never mint cache entries

`--flip-proxy` is explicit because it changes how your WHOLE site is served (apex goes behind the proxy).

### Outputs & custody

| file | class | custody |
|---|---|---|
| `ust-genesis`, `ust-keylog-0` | PUBLIC | verifiable by anyone — `ust verify` them |
| `genesis-key.enc.b64` | 🧊 COLD | crown backup — keep the file and its passphrase APART; needed ~yearly (rotate/revoke) |
| `operational-key.b64` | 🔥 WARM | your producer's signing-key secret (an env var of YOUR naming), then **DELETE the file** |

### Profiles — each tier is about its own thing

| profile | root | backup |
|---|---|---|
| `bronze` | software | plain b64 (quick floor) |
| `silver` | software | **passphrase-encrypted** (the standard operator ceremony) |
| `gold` | **hardware** (pkcs11 / air-gapped) | — this CLI cannot drive a hardware signer yet and **refuses honestly** instead of pretending; a silver root can be superseded by a hardware one later, without invalidating anything already signed |

Other flags: `--max-partitions N` (signed capacity — bounds earned by ceremony) · `--witness url,url` (prepared at ceremony; execute later with `ust witness rekor`). Every option is also asked interactively — flags only preselect.

## `ust discovery` — attest any stack

Four probes of what a publisher must SERVE for anyone to resolve their identity — fail-closed, honest verdict:

```
✅ the served genesis verifies on its own and matches the expected hash
✅ _ust TXT carries the same hash        (mismatch = FAILED, absence = NOT ATTESTED)
✅ query-robustness: a random unknown ?param returns byte-identical bytes
⬜ byte-agreement: every declared --mirror carries the same content_hash
```

Verdict: `ATTESTED` (everything ran and passed) / `PARTIAL` (no violation, but unchecked properties remain — with targeted hints) / `FAILED` (exit 1). Conformance is never granted on unchecked properties.

**What the fourth probe is not.** The protocol also obliges an operator not to rest availability on one vendor —
and that duty is *not attestable*. Fetching two URLs and comparing hashes proves the copies **agree**; whether they
sit in different failure domains is invisible in what they serve, since two hostnames on one provider look
exactly like two vendors. So this tool attests agreement and never reports independence, whoever named the
copies. Independence reaches a verdict the same way it does everywhere else in UST: from *your* configuration
or outside evidence, never from the publisher's own list.

## Custody model

The MCP holds no key; this CLI signs locally with keys that never leave your machine. The ceremony tool never emits an output it has not verified, and never claims a stage it did not run.
