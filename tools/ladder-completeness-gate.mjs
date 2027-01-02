// SPDX-License-Identifier: Apache-2.0
// @assurance 2 canfail:yes literal-ok:LAYERS is the five-layer law itself, not a roster of instances — a wrong entry there would be a different law, not a stale list — live rounds enumerated from CHANGELOG; the retro pin bounds a CLOSED table only
// Ladder COMPLETENESS gate (#99) — the law of this repo is `math → spec → code → vector → test`, in BOTH
// directions, closed by a CHANGELOG row. Nothing enumerated the law itself, so on 2026-07-27 three rounds shipped
// with layers skipped and all 42 gates stayed green through every one of them:
//
//   rev92(d)  math ✗  spec ✗  code ✓  vector ✗  test ✓
//   rev93     math ✓  spec ✓  code ✓  vector ✗  test ✓
//   rev94     math ✓  spec ✗  code ✓  vector ✗  test ✓   ← spec and vector filled only because the owner ASKED
//
// Every artifact looked complete: green CI, a dense changelog row, a passing conformance suite.
//
// SOME SKIPS ARE LEGITIMATE, AND THAT IS THE WHOLE DESIGN. rev92's argv half genuinely has no formal-model content
// — "a verdict is a function of its argument" is what a function IS, not a theorem — and forcing model prose to
// satisfy a gate would be the patch this repo rejects. So the gate does NOT demand a reference on every layer. It
// demands a DECISION on every layer: a reference that RESOLVES, or an exclusion carrying its reason IN THE FILE.
// Same discipline already used for excluded members elsewhere: the boundary is visible rather than absent.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { releaseRoute } from './release-checks/policy.mjs';

const U = (p) => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const CI_YML = (() => { try { return U('.github/workflows/ci.yml'); } catch { return ''; } })();
const REG = JSON.parse(U('tools/ladder-registry.json'));
const MODEL = U('spec/UST-1.0-formal-model.md');
const SPEC = U('spec/UST-1.0.md');
const CHANGELOG = U('CHANGELOG.md');
const VECTORS = JSON.parse(U('vectors/conformance-vectors.json')).vectors;
// The executed roster spans BOTH suites. Resolving only the core's meant every round whose test layer lands in
// the operator layer had to be recorded as an exclusion — the gate would have been blind to exactly the work it
// was watching. Each roster is bound to the digests of the source it came from, and a roster whose digests no
// longer match is REJECTED rather than trusted: a stale list of names answers for a suite that has changed.
const roster = (rel, sources) => {
  let m; try { m = JSON.parse(U(rel)); } catch { return { checks: [], stale: rel + ' is missing — the gate cannot resolve test references against it' }; }
  for (const [k, f] of Object.entries(sources)) {
    const want = createHash('sha256').update(readFileSync(new URL('../' + f, import.meta.url))).digest('hex');
    if (m.source?.[k] !== want) return { checks: [], stale: `${rel} was generated from a different ${f} — regenerate it, do not resolve against it` };
  }
  return { checks: m.checks ?? m, stale: null };
};
const CORE_R = roster('vectors/conformance-checks.json', { conformance: 'packages/ust-protocol/conformance.mjs', index: 'packages/ust-protocol/index.mjs' });
const OP_R = roster('vectors/operator-checks.json', { conformance: 'packages/ust-operator/conformance.mjs', index: 'packages/ust-operator/index.mjs' });
const EXECUTED = new Set([...CORE_R.checks, ...OP_R.checks]);

const fail = [];
let pass = 0;
const check = (ok, msg) => { if (ok) pass++; else fail.push(msg); };
// A roster whose digests no longer match its source is not evidence — say so here rather than resolving against it.
check(!CORE_R.stale, 'core roster: ' + CORE_R.stale);
check(!OP_R.stale, 'operator roster: ' + OP_R.stale);


const LAYERS = ['math', 'spec', 'code', 'vector', 'test'];
const MIN_REASON = 60;   // a reason shorter than this is a placeholder, not a decision

// Each layer's reference must RESOLVE against the artifact it names — a registry of strings nobody checks is a
// second place to be wrong, which is the defect class this repo spends most of its gates on.
const PKG = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
// Diarium and the release checks have separate contracts. A qualified reference
// resolves within its contract. Unqualified references belong to the protocol.
const PROFILE = 'packages/diarium/';
const RELEASE = 'tools/release-checks/';
// Preserve the original test target when CI reaches it through the
// independent entry. A filename in prose or in a nearby step is insufficient.
const releaseCommands = CI_YML.split('\n').flatMap(line => {
  const match = /^\s*(?:-\s*)?run:\s*(.+?)\s*$/.exec(line);
  return match ? [match[1]] : [];
});
const entry = U(RELEASE + 'suite.mjs');
const scheduled = releaseRoute({ commands: releaseCommands, entry });
const releaseTest = f => f === RELEASE + 'checks.test.mjs' && scheduled &&
  [f, RELEASE + 'required.mjs', RELEASE + 'suite.mjs'].every(path => U(path).trim().length > 0);
check(!releaseRoute({ commands: releaseCommands, entry: '/*\n' + entry + '\n*/' }),
  'a comment containing the entry cannot establish that the suite runs');
check(!releaseRoute({ commands: [], entry }),
  'the release test needs a workflow step');
// Only these two local profiles provide a model, specification, fixed answers and a CI test.
const profileFor = (v) => [PROFILE, RELEASE].find((base) => typeof v === 'string' && v.startsWith(base));
const heading = (v, file, kind) => {
  const [path, title, extra] = v.split(' :: ');
  const base = profileFor(v);
  if (!base || path !== base + file || extra !== undefined || !title?.startsWith(kind)) return false;
  return U(path).split(/\r?\n/).filter((line) => line === '## ' + title).length === 1;
};
const applicationVector = (v) => {
  const [path, id, extra] = v.split(' :: ');
  const base = profileFor(v);
  if (!base || path !== base + 'vectors.json' || !id || extra !== undefined) return false;
  const hits = JSON.parse(U(path)).vectors.filter((x) => x.id === id);
  if (hits.length !== 1) return false;
  const { input, expected } = hits[0];
  if (base === RELEASE) return input && typeof input === 'object' && expected !== undefined ? hits[0] : false;
  if (!input?.ref || typeof input.body !== 'string' || typeof input.rules !== 'string'
    || (!!expected?.data?.entry === !!expected?.reject)) return false;
  return hits[0];
};
// Five existing files can still name five unrelated things. Follow the vector's own
// rule back to the evidence row and the implementation it names. Each suite
// checks its table in both directions and exercises the cited implementation.
const oneApplicationRule = ({ math, spec, code, vector, test }) => {
  if (![math, spec, code, vector, test].every((v) => typeof v === 'string')) return false;
  const answer = applicationVector(vector);
  if (!answer || !/^S\d+$/.test(answer.rule)) return false;
  const n = answer.rule.slice(1);
  const [file, name, extra] = code.split(' :: ');
  const base = profileFor(vector);
  if (extra !== undefined || !/^[a-zA-Z]\w*$/.test(name ?? '')) return false;
  if (base === RELEASE) {
    if (file !== RELEASE + 'policy.mjs' || !releaseTest(test.split(' :: ')[0])) return false;
  } else if (!/^packages\/diarium\/bin\/(?:entry|diarium)\.mjs$/.test(file)
    || test.split(' :: ')[0] !== PROFILE + 'test/profile.test.mjs') return false;
  const row = U(base + 'SPEC.md').split('\n').find((s) => s.startsWith('| [M' + n + ']'));
  if (!row) return false;
  const [, , rule, symbols, ids] = row.split('|').map((s) => s.trim());
  let source;
  try { source = U(file); } catch { return false; }
  return math.startsWith(base + 'MODEL.md :: M' + n + '.') && spec.startsWith(base + 'SPEC.md :: S' + n + '.')
    && rule === answer.rule && ids?.includes('`' + answer.id + '`') && symbols?.includes('`' + name + '`')
    && (source.includes('function ' + name + '(') || (base === PROFILE && source.includes("cmd === '" + name + "'")));
};
// The shell expands the test glob. Require one direct child, the exact npm command
// and its own workflow step. A neighbouring script or an unexecuted file cannot count.
const diariumTest = (f) => /^packages\/diarium\/test\/[\w-]+\.test\.mjs$/.test(f)
  && PKG.scripts?.['test:diarium'] === 'node --test packages/diarium/test/*.test.mjs'
  && /^\s*(?:-\s*)?run:\s*npm run test:diarium\s*$/m.test(CI_YML);
const RESOLVES = {
  math: (v) => profileFor(v) ? heading(v, 'MODEL.md', 'M') : MODEL.includes(v),
  spec: (v) => profileFor(v) ? heading(v, 'SPEC.md', 'S') : SPEC.includes(v),
  code: (v) => { const f = v.split(' :: ')[0].trim(); try { U(f); return true; } catch { return false; } },
  vector: (v) => profileFor(v) ? !!applicationVector(v) : VECTORS.some((x) => x.id === v),
  // A test reference is EVIDENCE THAT SOMETHING RAN. Usually that is a conformance check id from one of the
  // two rosters. But a round whose test layer is a GATE has no check id — the gate itself is the executed
  // artifact, and refusing it would force such rounds into exclusions, which is how a gate goes unrecorded.
  // Accepted only when the file exists AND the CI workflow actually invokes it: a path nobody runs is not
  // evidence, it is a claim.
  test: (v) => {
    if (EXECUTED.has(v)) return true;
    const f = v.split(' :: ')[0].trim();
    // The path shape was `tools/` only because every gate happened to live there. #144's evidence is a test file
    // beside the package it executes (`packages/ust-protocol/browser-build.test.mjs`) — it loads the BROWSER build,
    // which no gate could do from `tools/` without duplicating the substitution. The two things this rule actually
    // checks are unchanged and both still enforced below: the file EXISTS, and CI genuinely invokes it. Widening
    // the accepted location does not weaken either; refusing it would have pushed a round that added a gate into
    // an exclusion, which is precisely how a gate goes unrecorded.
    if (!/^(tools|packages)\/[\w./-]+\.mjs$/.test(f)) return false;
    try { U(f); } catch { return false; }
    if (f === RELEASE + 'checks.test.mjs') return releaseTest(f);
    if (diariumTest(f)) return true;
    // CI may invoke a gate DIRECTLY or through an npm script, and both are "CI actually runs it" — the property this
    // rule is about. Reading only the workflow text rejected `tools/ceremony-selfcheck-gate.mjs` because the step is
    // `npm run test:ceremony`, so the gate was demanding a spelling rather than the fact. Resolve the indirection.
    if (CI_YML.includes(f)) return true;
    const scripts = PKG.scripts ?? {};
    for (const [name, body] of Object.entries(scripts))
      if (CI_YML.includes(`npm run ${name}`) && String(body).includes(f)) return true;
    return false;
  },
};

// ── WHERE a round is recorded moved, and the gate had to move with it (round 77). The reference-checker rev-ladder
// is CLOSED at rev95, which carried rounds 1-61. The ROUND counter did not restart: round 62 onward are rows in the
// version-line tables (`## rc.NN line`), one continuous sequence — `revN` was the audited artifact's label, never the
// round number. Keying the law's accounting to a finished table meant a new round could only be accounted by
// being filed INTO that table — which is precisely the misfiling of round 76, where the gate's own demand for a
// ladder row pushed the record deeper into the wrong place instead of objecting to the place.
const VERSION_ROUNDS = (() => {                       // enumerate the DOMAIN from the file, never a sample
  const rounds = new Set();
  for (const sec of CHANGELOG.split(/^## /m)) {
    if (!/^rc\.\d+ line/.test(sec)) continue;         // version lines only — the ladder's 2nd column is also numeric
    for (const m of sec.matchAll(/^\| .+? \| (\d+) \|/gm)) rounds.add(Number(m[1]));
  }
  return rounds;
})();
check(VERSION_ROUNDS.size > 0, 'no version-line round rows found — the live probe has gone blind');

check(Array.isArray(REG.records) && REG.records.length > 0, 'the ladder registry is empty — the gate would be vacuous');

for (const rec of REG.records) {
  const isLadder = rec.rev !== undefined;
  const key = isLadder ? rec.rev : `round ${rec.round}`;
  if (isLadder) {
    check(/^rev\d+$/.test(rec.rev || ''), `a record has no well-formed rev: ${JSON.stringify(rec.rev)}`);
    // the round it accounts for must EXIST in the ladder
    check(new RegExp(`^\\| \\*\\*${rec.rev}\\*\\*`, 'm').test(CHANGELOG), `${rec.rev} is accounted for here but has no row in the CHANGELOG ladder`);
  } else {
    check(Number.isInteger(rec.round), `a record is keyed by neither a well-formed rev nor an integer round: ${JSON.stringify(rec)}`);
    check(VERSION_ROUNDS.has(rec.round), `${key} is accounted for here but has no row in any version-line table — a round is accounted where the work is RECORDED`);
  }
  for (const layer of LAYERS) {
    const v = rec[layer];
    if (v === undefined || v === null) { fail.push(`${key}: layer '${layer}' is neither referenced nor excluded — an ABSENCE, which is exactly what this gate exists to stop`); continue; }
    if (typeof v === 'object') {
      const why = (v.excluded ?? '').trim();
      check(why.length >= MIN_REASON, `${key}: layer '${layer}' is excluded with a reason of ${why.length} chars — under ${MIN_REASON} is a placeholder, not a decision`);
      continue;
    }
    check(typeof v === 'string' && v.trim().length > 0, `${key}: layer '${layer}' is an empty reference`);
    check(RESOLVES[layer](v), `${key}: layer '${layer}' names "${String(v).slice(0, 70)}…" and it does NOT resolve in the artifact it points at — a registry nobody checks is a second place to be wrong`);
  }
  const profile = [rec.math, rec.spec, rec.vector].map(profileFor).find(Boolean);
  if (profile) {
    check(oneApplicationRule(rec), `${key}: ${profile} references do not trace one rule through all five layers`);
    // Both vectors exist and both run. Swapping in an answer for a different rule must still fail.
    const rule = typeof rec.vector === 'string' && applicationVector(rec.vector)?.rule;
    const other = JSON.parse(U(profile + 'vectors.json')).vectors.find((v) => v.rule !== rule);
    const mismatch = profile + 'vectors.json :: ' + other?.id;
    check(RESOLVES.vector(mismatch) && !oneApplicationRule({ ...rec, vector: mismatch }),
      `${key}: cannot distinguish another rule's real answer from the cited ${profile} vector`);
  }
}

// ── the RETRO baseline. 94 rows existed when this landed and they cannot be back-filled in one sitting, so the
// unaccounted count is pinned and may only ever SHRINK — the same shape as the vacuity residual pin.
const ladderRevs = [...CHANGELOG.matchAll(/^\| \*\*rev(\d+)\*\*/gm)].map((m) => 'rev' + m[1]);
const accounted = new Set(REG.records.map((r) => r.rev));
const unaccounted = ladderRevs.filter((r) => !accounted.has(r));
check(ladderRevs.length > 0, 'no rev rows found in the CHANGELOG — the retro probe has gone blind');
check(unaccounted.length <= REG.unaccounted_pin,
  `the UNACCOUNTED residual grew: ${unaccounted.length} ladder rows have no record, pinned at ${REG.unaccounted_pin}. A NEW round must be accounted for; lower the pin as old ones are back-filled, never raise it.`);
if (unaccounted.length < REG.unaccounted_pin) console.log(`  ℹ  unaccounted ${unaccounted.length} < pin ${REG.unaccounted_pin} — lower the pin in tools/ladder-registry.json`);

// ── the LIVE leg (round 77). The retro pin above is a bound on a CLOSED table and can only shrink; it says nothing
// about work happening now. From `first_accounted_round` on, a version-line round MUST be accounted — no pin, no
// residual, no grace. Rounds below it predate the rule and are REPORTED rather than gated: pretending history
// complied would be the same dishonesty as a pin that silently rises.
const FIRST = REG.first_accounted_round;
const liveRounds = [...VERSION_ROUNDS].filter((r) => r >= FIRST).sort((a, b) => a - b);
const accountedRounds = new Set(REG.records.filter((r) => r.round !== undefined).map((r) => r.round));
check(Number.isInteger(FIRST), 'first_accounted_round is not an integer — the live leg would have no floor and pass for anything');
for (const r of liveRounds)
  check(accountedRounds.has(r), `round ${r} is RECORDED in a version line but has no five-layer record — the law applies to the round that shipped, not only to a closed audit arc`);
const legacyRounds = [...VERSION_ROUNDS].filter((r) => r < FIRST).length;
if (legacyRounds) console.log(`  ℹ  ${legacyRounds} version-line round(s) below the floor of ${FIRST} are reported, not gated — the rule starts where it was written, and says so`);

// ── the pin must be able to FAIL, and so must each leg.
check(REG.unaccounted_pin < ladderRevs.length, 'the pin is not below the row count — it would accept a fully unaccounted ladder');
check(liveRounds.length > 0, 'the live leg found no round at or above the floor — it would pass vacuously');
// The control below must be a DISCRIMINATION on real data, not an assertion against an impossible literal:
// `!VERSION_ROUNDS.has(-1)` was the first version of it and proved nothing, since no table can carry -1. A leg is
// shown to work by exhibiting a real row its predicate REFUSES — here a recorded round below the floor, which is
// genuinely unaccounted. If back-filling ever accounts for every legacy round this control goes silent, and the
// message says so rather than letting it rot into another free pass.
const belowFloor = [...VERSION_ROUNDS].filter((r) => r < FIRST);
const refused = belowFloor.filter((r) => !accountedRounds.has(r));
check(belowFloor.length === 0 || refused.length > 0,
  'the coverage predicate accepted every recorded round, including unaccounted ones below the floor — it does not discriminate, so the live leg would pass for anything');
check(!RESOLVES.vector('this-vector-does-not-exist'), 'the vector resolver accepts a name no vector carries — leg would pass for anything');
check(!RESOLVES.test('this check never ran'), 'the test resolver accepts an id the executed manifest lacks');
check(!RESOLVES.math('a sentence the formal model does not contain at all, anywhere'), 'the math resolver accepts prose the model lacks');
check(!RESOLVES.math(PROFILE + 'MODEL.md :: M3. Disjoint') && !RESOLVES.spec(PROFILE + 'MODEL.md :: M3. Disjoint partitions'),
  'an incomplete heading or a reference into the wrong application layer was accepted');
check(!RESOLVES.vector(PROFILE + 'vectors.json :: missing-answer'), 'the application resolver accepted an unknown vector');
check(!diariumTest(PROFILE + 'bin/entry.mjs') && !diariumTest(PROFILE + 'test/sub/profile.test.mjs'),
  'the Diarium test glob accepted a file it cannot run');

console.log(`\n  ladder completeness   PASS ${pass}   FAIL ${fail.length}   (${REG.records.length} accounted · ${unaccounted.length} unaccounted, pin ${REG.unaccounted_pin} · ${LAYERS.length} layers)`);
if (fail.length) { fail.forEach((f) => console.log('    ✗ ' + f)); process.exit(1); }
console.log('  ✓ every accounted round decides all five layers — each reference resolves, each exclusion carries its reason');
