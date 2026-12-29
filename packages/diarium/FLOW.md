<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Walk through a handoff

The example uses a disposable directory and synthetic tasks. Run each block in the same shell.
Before running the CLI, follow the [signing material instructions](./README.md#sharing-a-store)
and make sure Git ignores the local signing file.

## Set up a writer

```sh
mkdir diary-demo
cd diary-demo
git init -q
npm init -y
npm install --save-dev diarium
```

Set up the ignore rules in this directory before the first status check.

```sh
npx diarium status
```

The first status check creates an empty `diarium/rules.md`. A write stops here until
the project supplies instructions. Supply a rule of your own. This example asks for one
observation and leaves the text length uncapped.

```sh
printf '%s\n' 'Describe one observation that changed the next step.' > diarium/rules.md
npx diarium closed DEMO-7 --title "Check ordering"
```

Run `npx diarium status` now to see the pending task. Its exit code is 1 while a note is due.
The task title stays in the pending queue. Only the task reference and applicable task metadata
enter the signed record.

## Write the simplest entry

```sh
printf '%s\n' 'Renaming the files left the reading order unchanged.' > note.md
npx diarium write DEMO-7 note.md
npx diarium status
```

The first record has just the `entry` partition. The pending task has been discharged. The
manual report time is recorded as `task.reported_at`. An event from a tracker scan would carry
`task.closed_at` and `task.closed_via` instead.

## Add application data

Save the following synthetic input as `review.json` alongside `note.md`.

```json
{
  "author": { "model": "Model A", "role": "reviewer", "name": "River" },
  "references": {
    "issues": ["example/demo#18"],
    "trackers": ["DEMO-7"],
    "commits": ["abc1234"],
    "changelog": ["CHANGELOG.md#v2"],
    "documents": ["docs/decision.md"]
  },
  "context": {
    "project": "demo",
    "version": "2.0",
    "revision": "abc1234",
    "data": { "phase": "review" }
  },
  "partitions": {
    "review": { "verdict": "repeat", "notes": ["second pass"] },
    "bench": { "samples": "12" }
  }
}
```

```sh
printf '%s\n' 'A second pass exposed the missing sample.' > next.md
npx diarium write DEMO-8 next.md --meta review.json
npx diarium verify
npx diarium read --depth all
npx diarium read --depth all --json > ordered.json
```

The second record has six partitions. Each is a `captured` envelope and has
a matching entry in `state.hashes`.

| Name under `state.data` | Origin of its `value` |
| --- | --- |
| `entry` | Text of `next.md` and task `DEMO-8` |
| `author` | The three author declarations |
| `references` | Five lists of references |
| `context` | Project, version, revision and application data |
| `review` | `{"verdict":"repeat","notes":["second pass"]}` |
| `bench` | `{"samples":"12"}` |

There is no `partitions` wrapper on the wire. The direct write has no closure time. The
reference to `example/demo#18` remains an author-supplied link. The signer does not attest
that the issue exists or that the review was correct.

## Give the next reader a copy

Copy only the signed files. Invoke the same CLI from a different working directory.
No rules, settings, original tracker or signing material are present there.

```sh
mkdir -p reader/diarium
cp diarium/*.ust.json reader/diarium/
cd reader
../node_modules/.bin/diarium verify
../node_modules/.bin/diarium read --depth all
../node_modules/.bin/diarium render
```

The verified signer is the same for both records. Only the second declares an author.
For an independent check, compare `state.provenance.prev` of the second document with the
first document's `contentHash` computed by `ust-protocol`. Filenames do not decide order.

## Use a tracker instead

A GitHub project can set `sources` to `[{"type":"github","repo":"example/demo"}]`.
A local tracker can use `[{"type":"bd","cwd":"."}]`. Use both entries in the same array
to watch both. Replace the example repository with one you have permission to read.

Run `diarium scan` once for a baseline, then again after a task closes. Check `diarium status`
and use the exact task reference it reports. A first scan skips historical closures. An
unreachable tracker retains its cursor. Keep task references, filenames, custom
data and the distribution of the diary consistent with your project's privacy rules.
