// SPDX-License-Identifier: Apache-2.0
// @assurance 3 canfail:yes — the legacy ordering exceptions and the limit on untraced versions are manual
// Version-truth gate — a version must be traceable to a written round, and the distance to what the
// world can install must be a NUMBER somebody looked at.
//
// `npm-drift-check` guards the opposite direction: a PUBLISHED version is immutable, and it states that
// "repo is ahead, publish pending" is the honest state. It is — right up until nobody measures how far
// ahead. On 2026-07-28 that distance was measured for the first time and every leg of it had rotted:
//
//   · the CLI published as `latest` was 22 candidates behind the working copy and MISSING TWO CHECKS
//     outright, so a stranger attesting the serving contract ran a weaker instrument than CI does (#103)
//   · the reference operator's engine ran `ust-protocol@rc.12` while `latest` was rc.32 — twenty
//     candidates — and its declared range `^1.0.0-rc.12` had permitted the newer one the whole time.
//     Only a lockfile held it. The capability it lacked was the checkpoint `interval`, which is what
//     lifts a stream verdict off `chain-consistent`, so hours sealed unbounded for as long as the pin stood
//   · the CHANGELOG header read `rc.37 line` while package.json read rc.38, and the bump was recorded by
//     EDITING that header — succession by removal, the thing §12.1 forbids an identity to do, applied to
//     the ledger of the protocol that forbids it
//
// None of those is a code defect and every one of them changes what a consumer gets. So this gate checks
// the two legs that are decidable from inside this repository:
//
//   A. every workspace version is traceable to a line section in the CHANGELOG — a version nobody can
//      trace back to a round is the same defect as a claim nobody can trace back to a measurement
//   B. measure the named exports and commands that latest lacks. A declared hold permits
//      the observed gap while preserving it in the report. An inconclusive read blocks the
//      live check. The separate offline controls exercise the decisions without npm access.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareSurface, versionOrder, versionRecorded, PARTIAL_RELEASE } from './release-checks/policy.mjs';
import { inspectArchive, surface } from './release-checks/registry.mjs';
import { gateObserver } from './release-checks/observations.mjs';

const gate = gateObserver('comparison');

const root = fileURLToPath(new URL('..', import.meta.url));
// #103 brought the capability gap to zero when that line shipped. Later releases
// introduced an explicit hold. Only the limit on untraced versions is pinned here.
// A hold affects the verdict on additional capabilities, never the counts.
const PIN = {
  untraced: 0,          // lowered 2026-08-09 — every version now traces to a written line; the ratchet may only shrink
};

// The line marker applies to the whole workspace. npm-drift independently checks
// that the heading matches the publication state of the core package.
const CHANGELOG = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
const heldBackFor = (protoVersion) => {
  const line = (String(protoVersion).match(/rc\.(\d+)/) || [])[0];
  if (!line) return false;
  const m = CHANGELOG.match(new RegExp(`^## ${line.replace('.', '\\.')} line(.*)$`, 'm'));
  return m?.[1].trim() === '— unpublished';
};

const fail = []; const notes = []; let pass = 0;
const check = (ok, msg) => { if (ok) pass++; else fail.push(msg); };

// the workspace DIRECTORY travels with the manifest. Deriving it from the package name looked
// obvious and was wrong — `@ust-protocol/mcp` lives in `packages/ust-mcp`, not `packages/mcp`.
const workspaces = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).workspaces;
const pkgs = [];
for (const dir of workspaces) {
  try {
    const { name, version, ...manifest } = JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8'));
    if (!name || !version || pkgs.some((p) => p.name === name)) throw new Error();
    pkgs.push({ ...manifest, name, version, dir });
  } catch { fail.push(dir + '/package.json: missing, invalid or duplicate workspace identity'); }
}
check(pkgs.length >= 3, 'Only ' + pkgs.length + ' workspace packages resolved. The gate would be near-vacuous.');
check(pkgs.some((p) => p.name === 'ust-protocol'), 'Missing core workspace');
// The release LINE covers the whole set, so being held back is one fact about the tree, not nine.
const HELD_BACK = heldBackFor(pkgs.find((p) => p.name === 'ust-protocol')?.version);

// ── A. every version traceable to a written line ────────────────────────────────────────────────────
const CH = CHANGELOG;
const lineHeads = [...CH.matchAll(/^## (?:\[Unreleased\] — )?(rc\.\d+)[^\n]*$/gm)].map((m) => m[1]);
check(lineHeads.length >= 1, 'no `## … rc.N line` section found — versions have nowhere to be traced to');

// ── the SHAPE of the record, measured 2026-07-31 after the owner read it and asked what it was. `rc.46` had TWO
// section headers: one carrying `PUBLISHED 2026-07-31`, one labelled `— unpublished` — for a version I had
// published myself — with rounds 121 and 122 filed under the section that called itself unpublished, in the
// opposite order to every other section in the file. The reader could not tell which rounds actually shipped.
//
// CLOSED 2026-07-31 by `c14d8dd` — release: rc.47 published — and the ledger carried two sections for one
// version. The guard this paragraph explains landed with it; noted 2026-08-05, appended rather than rewritten.
//
// This gate PRINTED the duplicate in its own failure text (`it has: rc.46, rc.46, rc.45, …`) and passed on it. A
// value a gate is willing to display and unwilling to check is the quietest way for a defect to be inside the
// evidence and outside the enforcement — so the shape is checked here, where the domain is already enumerated.
{
  const dupes = lineHeads.filter((v, i) => lineHeads.indexOf(v) !== i);
  check(dupes.length === 0,
    `the CHANGELOG has more than one section for ${[...new Set(dupes)].join(', ')} — a version is ONE line, and two ` +
    `sections for it split the rounds that shipped in it from the rounds that claim not to have. Merge them.`);

  // AT MOST ONE UNPUBLISHED LINE. A version line is opened by a PUBLICATION — the header of every published one
  // says so ("Opened because rc.N is PUBLISHED and a published version is immutable") — and a round that lands
  // while the line is still open belongs in that line as another ROW. MEASURED 2026-07-31: three stacked
  // `## rc.NN line — unpublished` headers, rc.49 / rc.50 / rc.51, each opened by a round and each carrying its own
  // justification for being opened. Review found the justifications had become a system in their own right, which
  // is the duplicate-rc.46 shape again — satisfying a surface by ADDING structure instead of using what is there.
//
// CLOSED 2026-07-31 by `5239b28b` — types(rev69): the union I called untypeable, and the third stacked
// unpublished line. In this tree a narration is written in the commit that fixes what it describes, and
// blame places this paragraph there; noted 2026-08-05, appended rather than rewritten.
  const unpubCount = (CH.match(/^## rc\.\d+ line — unpublished/gm) ?? []).length;
  check(unpubCount <= 1,
    `${unpubCount} version lines are headed \`— unpublished\`. A line is opened by a PUBLICATION and never by a ` +
    `round: while the current line is unpublished, a new round is another ROW in it. Merge them, keeping every row.`);

  // MEASURED, not assumed: 5 sections read newest-first, 1 oldest-first, 3 carry a single row, and rc.38/rc.39 are
  // neither. So "newest-first" is the convention of the file without being true of all of it, and round 67 owns two
  // rows (`cli rc.68` and `ledger`) where the file's own format for a multi-artifact round is one row with `<br>`.
  // Those are HISTORICAL records. Rewriting their prose to satisfy a gate written years later would be editing the
  // record to fit the tool, so the legacy is NAMED and pinned here instead — it can shrink, never grow, and every
  // section written from now on is held to the convention.
  //
  // Reported honestly because the first run of this leg cried 15 duplicate rounds and 14 were MY OWN noise: the
  // scanner was reading the rev-ladder and milestone tables too, where `| **LIGHT** | 6 |` is not a round at all.
  const LEGACY_UNORDERED = new Set(['rc.39', 'rc.38', 'rc.37']);   // three, all older than the convention
  const LEGACY_TWICE = new Set([67]);

  const bodies = CH.split(/^## /m).slice(1).filter((b) => /^rc\.\d+/.test(b));
  const rowsIn = (b) => [...b.matchAll(/^\| .*? \| (\d+) \| /gm)].map((m) => Number(m[1]));
  for (const b of bodies) {
    const head = b.split('\n')[0], id = /^(rc\.\d+)/.exec(head)[1];
    check(!(/unpublished/i.test(head) && /\*\*PUBLISHED\b/.test(b)),
      `the section \`## ${head.trim().slice(0, 40)}\` is headed unpublished and carries a PUBLISHED banner — one of the two is false, and a reader cannot tell which`);
    const rounds = rowsIn(b);
    if (LEGACY_UNORDERED.has(id)) continue;
    check(rounds.every((n, i) => i === 0 || rounds[i - 1] > n),
      `rounds in \`## ${head.trim().slice(0, 40)}\` run ${rounds.join(', ')} — this file reads newest-first, and a section that does not reads as a different chronology rather than a different section`);
  }

  // a round is recorded ONCE across the version lines — the duplicate section is exactly how one could be filed twice
  const allRounds = bodies.flatMap(rowsIn);
  const twice = [...new Set(allRounds.filter((v, i) => allRounds.indexOf(v) !== i))].filter((n) => !LEGACY_TWICE.has(n));
  check(twice.length === 0, `round(s) ${twice.join(', ')} appear in more than one row — a round is one event and owes one row (this file's format for a multi-artifact round is ONE row with \`<br>\` between the versions)`);
  check(allRounds.length >= 20, `only ${allRounds.length} round row(s) parsed from the version lines — the row scanner has gone blind and the checks above passed for free`);
  for (const n of LEGACY_TWICE) check(allRounds.filter((x) => x === n).length > 1, `round ${n} no longer has two rows — the legacy pin outlived its reason and must be removed, not carried`);
}

// A package must be named WITH its version in the same round. The core alone owns a heading.
const untraced = pkgs.filter((p) => !versionRecorded({ ...p, changelog: CH })).map((p) => p.name + '@' + p.version);
check(untraced.length <= PIN.untraced,
  untraced.length + ' versions have no CHANGELOG row (pinned at ' + PIN.untraced + '): ' + untraced.join(', '));

// B. Measure only what we can observe. Keep coverage independent of the decision to allow a gap.
const partial = [];
let corePublished = false;
let pending = 0, unverified = 0, modules = 0, commands = 0, changed = 0, missingExports = 0, missingCommands = 0;
for (const pkg of pkgs) {
  const { name, version } = pkg;
  let stage = 'registry metadata';
  try {
    const { state, tags } = gate.lookup(pkg);
    if (name === 'ust-protocol') corePublished = state === 'published';
    if (state !== 'published') pending++;
    if (state === 'first') {
      notes.push(name + ': first publication pending. No latest artifact to compare.');
      continue;
    }
    const latest = tags.latest;
    const order = versionOrder(version, latest);
    if (order < 0) fail.push(name + ': latest is newer than the workspace version ' + version);
    if (order) notes.push(name + ': repo ' + version + (order > 0 ? ' ahead of ' : ' behind ') + 'latest ' + latest);
    stage = 'workspace entry points';
    const current = surface(join(root, pkg.dir), pkg);
    stage = 'latest archive or its declared entry points';
    const published = await inspectArchive(name, latest, surface);
    const diff = compareSurface({ current, latest: published, unpublished: HELD_BACK });
    if (current.exports && published.exports) modules++;
    else if (!current.exports && !published.exports) notes.push(name + ': CLI only. Comparing declared commands.');
    else notes.push(name + ': module entry point present on one side only.');

    const added = diff.addedExports.length + diff.addedCommands.length;
    commands += Object.keys(current.commands).length - diff.addedCommands.length;
    changed += diff.changedCommands.length;
    missingExports += diff.addedExports.length;
    missingCommands += diff.addedCommands.length;
    if (diff.changedCommands.length) notes.push(name + ': command entry file changed for ' + diff.changedCommands.join(', '));
    if (added) {
      const detail = name + '@' + latest + ' lacks ' + diff.addedExports.length + ' export(s) and ' +
        diff.addedCommands.length + ' command(s) present in ' + version + ' (' +
        [...diff.addedExports, ...diff.addedCommands].join(', ') + ')';
      if (diff.result === 'held') notes.push(detail + ' — held on the unpublished line');
      else if (order > 0) partial.push(detail + ' without a declared hold');
      else fail.push(detail);
    }
    if (diff.result !== 'gap') pass++;
  } catch {
    unverified++;
    fail.push(name + ': unverified ' + stage);
  }
}

// The release publishes core first. Without that observation a missing hold
// cannot be attributed to an interrupted release, even with --resume.
if (!corePublished) fail.push(...partial.splice(0));
const errors = fail.length + partial.length;
console.log('\n  version truth      PASS ' + pass + '   FAIL ' + errors + '   (' + workspaces.length + ' workspaces)');
for (const note of notes) console.log('    · ' + note);
console.log('  measured scope: ' + (pkgs.length - untraced.length) + '/' + workspaces.length +
  ' versions traced, ' + pending + ' pending, ' + (unverified + workspaces.length - pkgs.length) + ' unverified');
console.log('  compared ' + modules + ' module(s) and ' + commands + ' command(s), ' +
  changed + ' command entry file(s) changed');
console.log('  latest lacks ' + missingExports + ' observed export(s) and ' + missingCommands +
  ' command(s) across the measured packages');
for (const message of [...fail, ...partial]) console.log('    ✗ ' + message);
process.exitCode = fail.length ? 1 : partial.length ? PARTIAL_RELEASE : 0;
if (!fail.length) gate.complete(true);
