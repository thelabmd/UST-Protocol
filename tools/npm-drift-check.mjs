// SPDX-License-Identifier: Apache-2.0
// @assurance 1a canfail:yes — byte comparison against the PUBLISHED registry artifact
// npm-drift gate — a PUBLISHED version is immutable. The conformance version-gate keeps spec==package==vectors
// consistent INTERNALLY, but nothing stopped repo code from drifting under an already-published version label
// ("same version, different bytes" — how rc.6 gained `completeness` in-repo while npm rc.6 didn't have it).
// This closes the class: for every workspace package whose EXACT repo version exists on npm, download the
// published tarball and byte-diff every packaged file against the repo. Any difference ⇒ exit 1 with the rule:
// bump the version IN THE SAME COMMIT as the code change. An unpublished version is fine — that is the honest
// "repo is ahead, publish pending" state, visible as repo-version > npm-latest instead of invisible drift.
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { observe, inspectArchive } from './release-checks/registry.mjs';
import { PARTIAL_RELEASE, versionOrder, deliveryRecord, deliveryState } from './release-checks/policy.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const workspaces = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).workspaces;
const pubState = new Map();
let blockers = 0, partial = 0, checked = 0, pending = 0, unknown = 0, unknownTags = 0;
function fail(message, recoverable = false) {
  if (recoverable) partial++;
  else blockers++;
  console.error('  ✗ ' + message);
}

function walk(dir, base = '') {
  return readdirSync(dir, { withFileTypes: true }).flatMap((f) => {
    const rel = join(base, f.name);
    if (f.isDirectory()) return walk(join(dir, f.name), rel);
    if (!f.isFile()) throw new Error('Unsupported archive entry');
    return [rel];
  });
}

for (const ws of workspaces) {
  const pkg = JSON.parse(readFileSync(join(root, ws, 'package.json'), 'utf8'));
  const spec = pkg.name + '@' + pkg.version;
  let observed;
  try { observed = observe(pkg); }
  catch {
    unknown++;
    fail(ws + ': registry result unknown. Check the exact version, catalogue and dist-tags.');
    continue;
  }
  pubState.set(pkg.name, { ...observed, version: pkg.version });
  if (observed.state !== 'published') {
    pending++;
    console.log('  → ' + spec + ': publication pending (' +
      (observed.state === 'first' ? 'first publication' : 'latest ' + observed.tags.latest) + ')');
    continue;
  }
  try {
    const bad = await inspectArchive(pkg.name, pkg.version, (dir) => walk(dir).filter((file) => {
      try { return !readFileSync(join(dir, file)).equals(readFileSync(join(root, ws, file))); }
      catch { return true; }
    }));
    checked++;
    if (bad.length) fail(spec + ': repo differs from the PUBLISHED artifact of the same version — ' +
      bad.join(', ') + '\n    Bump the version in the same commit as the code change.');
    else console.log('  ✓ ' + spec + ': repo == published artifact');
  } catch {
    unknown++;
    fail(spec + ': cannot verify the published archive');
  }
}

// ── A DIST-TAG IS A POINTER, AND WE GATED ONLY WHAT IT POINTS AT.
// MEASURED 2026-07-30, after the owner noticed the tags looked odd: `ust-protocol@next` resolved to rc.36 — a
// version THIS REPO ITSELF deprecated as BROKEN, with a message saying it cannot be imported — and `npm i
// ust-protocol@next` duly failed with ERR_MODULE_NOT_FOUND. Worse, `npm i ust-protocol@rc` is the install command
// printed in that package's own README, and `rc` pointed at rc.22, nineteen versions and every key-handling round
// behind. Five more packages carried the same shape.
//
// CLOSED 2026-07-30 — // The tags were repointed on 2026-07-30 — registry metadata only, no republish — and each
// was verified by installing and importing it; this note was added afterwards, since the paragraph above records
// the measurement that produced the rule and not the repair. Noted 2026-08-05, appended rather than rewritten.
//
// The byte-diff above proves the ARTIFACT under a version label is immutable. It says nothing about which label a
// stranger actually resolves, and a tag is the only thing most people ever type. So: every tag of every package is
// enumerated from the registry and must point at the CURRENT published version, and never at a version we have
// disowned. A tag that should differ must say why, here, in the file.
// `latest` IS THE ONLY MAINTAINED TAG — 2026-08-08, and this is a measurement rather than a preference.
// The tags were enumerated against every consumer in the estate: not one reads `@rc` or `@next`, every
// dependent pins an exact `^1.0.0-rc.N` range, and the only code that mentioned them was this gate. A channel
// nobody reads is ceremony — and this ceremony cost NINE manual commands per release, because OIDC authorises
// `publish` and not `dist-tag`: measured as E401 in CI and again locally, so the second step of the two-step
// release could not be automated at all.
//
// The abandoned tags are left where they last pointed rather than deleted, since deleting them is the same
// manual operation that made them a burden. They are ABANDONED BY POLICY, and this gate says so on every run
// instead of failing the release over a channel with no reader. A tag that IS maintained still has to be right.
const MAINTAINED = 'latest';
// Read the version alongside the optional field. Empty output from a failed lookup
// can never establish that a tag is safe to use. Check live tags during holds too.
const known = new Map();
function deprecated(name, version) {
  const spec = name + '@' + version;
  if (!known.has(spec)) {
    const value = JSON.parse(execFileSync('npm', ['view', spec, 'version', 'deprecated', '--json',
      '--registry=https://registry.npmjs.org/', '--prefer-online'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000 }));
    // npm emits the version string directly when there is no deprecation field.
    if (value === version) known.set(spec, false);
    else if (value?.version === version && (value.deprecated === undefined || typeof value.deprecated === 'string'))
      known.set(spec, !!value.deprecated);
    else throw new Error('Unconfirmed deprecation status');
  }
  return known.get(spec);
}

for (const [name, { state, version, tags }] of pubState) {
  if (state === 'first') continue;
  for (const [tag, target] of Object.entries(tags)) {
    const label = name + '@' + tag + ' → ' + target;
    try {
      if (deprecated(name, target)) {
        fail(label + ' is deprecated');
        continue;
      }
    } catch {
      unknownTags++;
      fail(label + ': deprecation status unknown');
      continue;
    }
    if (tag !== MAINTAINED) {
      console.log('  ℹ ' + label + ' (legacy tag)');
      continue;
    }
    if (state === 'pending' || target === version) console.log('  ✓ ' + label);
    else fail(label + ' differs from the released version ' + version, versionOrder(version, target) > 0);
  }
}

// CONTROL: use an actual deprecated version to exercise the same observation.
try {
  if (!deprecated('ust-protocol', '1.0.0-rc.36')) fail('CONTROL: deprecation probe missed rc.36');
  else console.log('  ✓ CONTROL: the deprecation probe sees a really-deprecated version');
} catch { fail('CONTROL: cannot verify the known deprecation of rc.36'); }

// ── the version LINE's status marker must match the registry (round 77). A hand-written marker DRIFTS: the heading
// `## rc.38 line — published 2026-07-28` stood while rc.39 was published too and carried nothing, so the mark read
// as a distinction that did not exist. Published is the SILENT default — every line reaches it. The OPEN line is the
// one a reader must not have to guess, so it is the one that carries a mark, and the mark is answered by the
// registry this gate already queried rather than by memory.
const CL = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
const proto = pubState.get('ust-protocol');
if (!proto) fail('line-marker: publication of ust-protocol is unknown');
else {
  const line = 'rc.' + proto.version.split('-rc.')[1];
  const m = new RegExp('^## ' + line.replace('.', '\\.') + ' line(.*)$', 'm').exec(CL);
  const published = proto.state === 'published';
  const expected = published ? '' : '— unpublished';
  if (!m) fail('line-marker: no release heading for ' + proto.version);
  else if (m[1].trim() !== expected) {
    fail('line-marker: expected ## ' + line + ' line' + (expected ? ' ' + expected : '') +
      ' for the observed registry state', published && m[1].trim() === '— unpublished');
  } else console.log('  ✓ line-marker: ' + m[0] + ' matches the registry');
}

// The heading follows the core. The delivery issue follows the whole line, even after
// the core lands. Reuse the observations above and the tracker snapshot refreshed in CI.
if (pubState.size !== workspaces.length) fail('delivery: missing or duplicate workspace observation');
if (!blockers) {
  const record = deliveryRecord({ changelog: CL, version: proto.version });
  let tracker;
  try { tracker = JSON.parse(readFileSync(join(root, 'tools/tracker-state.json'), 'utf8')); }
  catch { /* Missing evidence is a hard failure below. */ }
  const packages = Object.fromEntries([...pubState].map(([name, { state, version, tags }]) =>
    [name + '@' + version, state !== 'published' ? 'pending' : tags.latest === version ? 'current' : 'lagging']));
  const delivery = deliveryState({ record, packages, tracker });
  if (['pending', 'deferred', 'partial', 'awaiting-evidence', 'verified'].includes(delivery)) {
    console.log('  · delivery: ' + delivery + ' · #' + record.issue + ' (tracker snapshot)');
    if (record.review) {
      const due = !record.review.startsWith('after ') && record.review <= new Date().toISOString().slice(0, 10);
      console.log('    review' + (due ? ' due' : '') + ' ' + record.review);
    }
  } else fail('delivery: ' + delivery + '. See tools/release-checks/SPEC.md S5 and S6.');
}

const result = blockers ? 1 : partial ? PARTIAL_RELEASE : 0;
console.log('\n' + (result ? '✗ npm-drift gate FAILED' : '✓ npm-drift gate holds') +
  ' — ' + checked + ' published checked, ' + pending + ' pending, ' + unknown + ' unverified package reads, ' +
  unknownTags + ' unverified tag read(s)');
process.exitCode = result;
