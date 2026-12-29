<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Diarium application profile

This profile describes the writer and the offline reader. It uses
[UST 1.0](https://github.com/thelabmd/UST-Protocol/blob/main/spec/UST-1.0.md)
§4.4 (partitions), §5 and §6 (values), §13 (bounds) and §17 (reserved names).
It adds no fields to the UST envelope. [The model](./MODEL.md) explains the invariants.

## S1. Rules and body

On the first `status`, `closed`, `scan` or `write`, create `diarium/rules.md` empty if missing.
Preserve existing bytes, including earlier defaults. When rules are blank, ask the owner to
write them. Reject a write if the rules or trimmed UTF-8 note are blank. Use ECMAScript
`trim` for both checks. Do not try to evaluate prose.

An optional line starts with `cap` (ASCII case insensitive) followed by a colon and decimal
digits. Allow whitespace around these tokens. A second directive, a malformed value or a
value outside 1 through 9007199254740991 is an error. Accept the trimmed note up to and
including the limit in UTF-16 code units. Without the line apply only the UST limits.
Exclude metadata from this text measurement.

## S2. Field admission

`write` takes a primary task reference and a text file. `--nothing-learned` adds
`learned = "none"` to the entry. `--meta` takes a UTF-8 JSON object. Reject duplicate
members at any depth, unknown sections, unknown fields in the standard groups and empty
groups. The same object and duplicate checks apply to settings. `--model`, `--role` and
`--agent-name` supply individual author fields. Reject repeated flags or a field supplied
twice. Never derive an optional value from the environment.

| Paths in the input | Value |
| --- | --- |
| `author.model`, `author.role`, `author.name` | A label |
| `references.issues`, `references.trackers`, `references.commits`, `references.changelog`, `references.documents` | A nonempty array of labels |
| `context.project`, `context.version`, `context.revision` | A label |
| `context.data`, `partitions.<name>` | A nonempty object of application data |

A label is a nonblank string without C0 or C1 controls, line or paragraph separators or
the direction controls listed in UST §6. Nested application data can use objects and
arrays. All recorded names and strings must be NFC and all leaves must be strings.

In `diarium/settings.json`, `fields` is an optional map from these paths to `required`,
`disabled` or `optional`. An explicit path overrides `*`. The fallback can be `disabled` or
`optional` and defaults to `optional`. A custom path uses the entire suffix after
`partitions.` as its name. Reject invalid policies, missing required values and supplied
disabled values. The primary task and note are always required.

## S3. Disjoint partitions

Write one LIGHT observation. Store the trimmed note and primary task in `entry.value`.
Each supplied standard group becomes a partition of the same name. Each member of
`partitions` becomes a separate partition under its own name. Each of these, including
`entry`, has exactly `kind = "captured"` and the corresponding public `value`.
There is no container partition. Omitted groups leave no trace.

A custom name must be a label without surrounding whitespace. Reserve `entry`, `author`,
`references`, `context`, `partitions`, `__proto__`, `constructor` and `prototype`.
The UST reserved names and bounds also apply. The limit of 64 partitions includes
`entry`. Use the protocol implementation to build and verify the full document before
persisting it. There must be exactly one hash for each data partition.

## S4. Sources and time

Keep the primary reference in `entry.value.task.ref`. A resolved GitHub reference carries
`source = "github"`, `id` and `node_id`. If lookup fails, preserve the qualified reference
with `source = "github-unresolved"`. Preserve a local task reference as `tracker-local` and
other text as `raw`. Additional references are declarations. Do not fetch them.

A pending file must match the task and carry a calendar date, time with seconds and
zone (`Z` or a numeric offset). Fractional seconds are allowed. A `github` or `bd` scan supplies
`task.closed_via` and `task.closed_at`. A manual or legacy pending file without that source
supplies only `task.reported_at`. Without a pending file omit all three. Keep writing time
in `state.time.generated_at`. Preserve historical `closed_at` without guessing its source.

For each tracker compare the instants in its batch to its own cursor. Use UTC for
ordering and preserve subsecond precision. Queue only events strictly later than the
cursor, then save the latest event's original timestamp. An unreadable batch must
leave its cursor unchanged. The `cursorCase` in the vectors includes different offsets
and an event one nanosecond past the cursor. The store test exercises it through `scan`.

## S5. Authorship

Render supplied author fields as declarations. Display the key ID derived from `sig.pub`
separately, only after LIGHT verification. A verified signature does not establish a
model's identity, the truth of a claim, the contents of a linked page or a trusted time.
Leave absent declarations absent. Multiple authors may use the same local key.

## S6. Append and handoff

Under a single writer, verify every original document and require one connected path
through the store, or an empty store. Require an observation with a captured `entry`
and string text. Earlier records may have text alone. Preserve the absence of a task
or author in those records. Reject gaps, forks, cycles and invalid signatures
before appending, reading or rendering. Append one new file pointing to the previous
head by content hash. Omit `prev` for the first entry. Remove a matching pending task only
after writing the verified file. A rejected input preserves the signed prefix and pending
work. Reading, rendering and verification require no local policy, tracker or signing key.
`read --depth all --json` returns the original documents in chain order.

## Evidence in both directions

The [vectors](./vectors.json) name their rule. Each positive answer fixes the entire
`state.data`, independent of the local key and clock. Each negative answer names the
refusal. The [profile tests](https://github.com/thelabmd/UST-Protocol/blob/main/packages/diarium/test/profile.test.mjs) compare real writes to these
answers and check every field against the same six policy cases. The
[store tests](https://github.com/thelabmd/UST-Protocol/blob/main/packages/diarium/test/store.test.mjs) exercise setup, both adapters, relocation, legacy
records, tampering and the consuming project's two renderers.

| Model | Rule | Implementation in `bin/` | Vector examples |
| --- | --- | --- | --- |
| [M1](./MODEL.md#m1-project-rules-and-text) | S1 | `ensure`, `textLimit`, `write` | `at-limit`, `past-limit`, `blank-rules` |
| [M2](./MODEL.md#m2-a-policy-over-partial-records) | S2 | `writeOptions`, `additions` | `required-missing`, `disabled-present`, `field-twice` |
| [M3](./MODEL.md#m3-disjoint-partitions) | S3 | `additions`, `write` | `portable-review`, `reserved-entry` |
| [M4](./MODEL.md#m4-time-and-references) | S4 | `resolveTask`, `scan`, `pendingTask` | `manual-report`, `tracker-observation`, `invalid-time` |
| [M5](./MODEL.md#m5-author-and-signer) | S5 | `attribution` | `next-author` |
| [M6](./MODEL.md#m6-local-append-and-handoff) | S6 | `chain`, `write`, `read` | `minimal`, `wrong-task` |
