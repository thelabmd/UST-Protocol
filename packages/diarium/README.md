<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# diarium

Portable agent memory in a verifiable UST stream.

```
npm i -D diarium
```

**Browser: node-only.** This package does **not** run in a browser, and that is a decision rather than an omission. See `ust:browser.why` in its `package.json` for the reason, and UST-Protocol#148 for what a browser can and cannot reach without it.

A task closes. The author writes a note. Diarium seals the text and task reference as a UST
`observation` linked to the preceding record by `prev`. A successor can verify that chain offline.

Start with [the walkthrough](./FLOW.md) or [connect an agent](./INTEGRATE.md).
For an independent implementation, follow the [model](./MODEL.md), the
[application profile](./SPEC.md) and its [input and expected output vectors](./vectors.json).

## First use

Run `diarium status` in the project directory. Installation itself is non-interactive. The first
`status`, `closed`, `scan` or `write` creates an empty `diarium/rules.md` if it is missing, shows
where to write your rules and initializes the store. Read that file before each entry. Diarium
checks for nonblank content before sealing. Your project decides what the prose should say.

An optional line such as `cap: 400` limits the trimmed text, measured in UTF-16 code units.
Metadata is separate. Omit the line to use only UST's format limits. A malformed, repeated,
nonpositive or unsafe integer limit stops the write. Existing rules, including those installed
by an earlier version, are preserved. Remove an existing cap explicitly to opt out.

Save your note in a file outside the store, then run `diarium write DEMO-7 note.md`. A pending
task remains due if the write fails. A project may choose to record no lesson with
`--nothing-learned`, which stores `entry.value.learned = "none"` alongside the text.

## What travels with an entry

The store is the portable part. A reader needs the signed files and the verifier. Reading, rendering and verification
work offline without the original tracker, writing rules, settings or signing material.

Every new record keeps the original `entry.value.text` and `entry.value.task`. Let **A** be the set of optional
partitions actually supplied. The keys of both `state.data` and `state.hashes` are exactly `{entry} ∪ A`.
The sets are disjoint. Each addition is a public `captured` partition under
[UST §4.4](https://github.com/thelabmd/UST-Protocol/blob/main/spec/UST-1.0.md#44-data--per-partition-kind-visibility--hashing-029-feature-in-the-namespaced-shape).
The writer infers no optional field from the working directory, task title or signing key.
An older record keeps its original bytes.

An author declares a model, a role on that task and optionally a name. LIGHT verifies the signature for a key.
Several authors may share it. A reader can inspect the key ID and the public key in `sig`. The signature alone
cannot identify a model or authenticate a link, a tracker event or a wall-clock time.

## Fields and policy

Use `diarium write DEMO-7 note.md --model "Model A" --role reviewer --agent-name River` for author
fields, or supply `--meta input.json` for any combination of the following. Both forms can be
combined if each field is supplied once. A task reference and a note remain the minimal input.

| JSON field or path | Input |
| --- | --- |
| `author.model`, `author.role`, `author.name` | Nonblank, single-line declarations |
| `references.issues`, `references.trackers`, `references.commits`, `references.changelog`, `references.documents` | Nonempty arrays of nonblank reference strings |
| `context.project`, `context.version`, `context.revision` | Nonblank strings selected by the author |
| `context.data` | A nonempty object of application data |
| `partitions.<name>` | A nonempty object stored directly as `state.data.<name>.value` |

Only supplied groups become partitions. `partitions` is an input container. A project may add
`review`, for example, without changing Diarium or UST. Values can nest objects and arrays.
Use NFC strings for every leaf, including counts and versions. Empty groups, duplicate keys,
unknown fields, reserved UST names and collisions with Diarium partitions are rejected.
See [a complete input and the resulting layout](./FLOW.md#add-application-data).

Configure each field in the optional `fields` object of `diarium/settings.json`. Policies are
`optional` (the default), `required` or `disabled`. A disabled value causes an error instead of
being discarded. The `*` fallback accepts `optional` or `disabled`. A named rule overrides it.
This example requires a role, allows one review partition and disables other extra fields.
Keep your existing `sources` and `cursors` when adding the `fields` member.

```json
{
  "sources": [],
  "cursors": {},
  "fields": {
    "*": "disabled",
    "author.role": "required",
    "partitions.review": "optional"
  }
}
```

These settings govern new writes only. A change to the policy never alters the history.

## Tracker events and time

The first setup detects a local tracker directory and the origin repository. Inspect `sources`
before running `scan`. Use `[]` for manual reporting. The two adapters use the `gh` and `bd`
commands. Each source has its own cursor. Its first scan establishes a baseline and later scans
queue observed closures, comparing timestamps as instants across offsets. Each poll
examines one batch (up to 100 GitHub issues or 400 local tasks). Poll regularly and
use `diarium closed DEMO-7` to report a task manually if the batch missed it.

The primary task lives at `entry.value.task`. A resolved GitHub issue includes its stable identifiers.
If lookup fails, the qualified reference is marked `github-unresolved`. Local task IDs stay local
to their tracker. Additional references are claims, and Diarium does not fetch or verify their targets.

| Field | Meaning |
| --- | --- |
| `task.closed_at` and `task.closed_via` | Closure timestamp reported by the indicated tracker |
| `task.reported_at` | Time recorded in a manual or older pending file without a tracker source |
| `state.time.generated_at` | Local writing time |

A direct write without a pending task supplies neither closure nor report time. Earlier records
may carry `closed_at` without identifying its source. Preserve that uncertainty when reading them.

## Commands

```text
diarium scan                    poll configured trackers
diarium status                  show the cap and tasks owing an entry, exit 1 if any are due
diarium closed <ref>            record a manual report
diarium write <ref> <file>      verify the store, seal, check and append
diarium read [--depth N|all]    newest first, default depth 3
diarium read --depth all --json original documents in chain order, oldest first
diarium verify                  check every seal and the chain
diarium render                  Markdown in chain order
```

## Sharing a store

All recorded data is public to anyone who receives the files. A task reference can also appear in
a filename. Keep private details out of shared records. Do not copy the signing material when sharing
a diary. Initial setup creates the local signing key in `.env` and warns if Git does not ignore it.
Ignore that file before starting. Back up the signing material separately and keep it under the
writer's control. A reader needs no signing access.

A dropped middle record breaks a link. A reader who retains a previous head can also compare it with
a new copy to detect a rollback. A self-contained copy alone cannot prove that its head is the latest.

## Tier and compatibility

Diarium uses `VALID:LIGHT` and the existing [UST protocol](https://github.com/thelabmd/UST-Protocol)
wire format. The CLI has its own release line. Existing signed records can be read without conversion.
