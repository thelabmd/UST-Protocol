// @assurance 4 canfail:cited:packages/ust-protocol/drift-guards.test.mjs — fixtures built here, asserted against the package that seals them
// The invariants that are diarium's OWN, not the protocol's. ust-protocol already proves that a seal verifies; what is
// unproven until tested here is the discipline layered on top — order taken from the chain rather than the filesystem,
// a refusal to extend a broken store, the cap, and one closure owing exactly one entry.
//
// Every case runs the real binary as a subprocess in a throwaway directory, because a test that imports the module
// would not exercise the thing that actually ships: an argv-driven CLI resolving its store from cwd.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, unlinkSync, copyFileSync, renameSync, existsSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, delimiter, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/diarium.mjs', import.meta.url));

const stores = new Set();
const mk = (rules = 'Record what changed your mind.') => {
  const cwd = mkdtempSync(join(tmpdir(), 'diarium-test-'));
  stores.add(cwd);
  if (rules !== null) {
    mkdirSync(join(cwd, 'diarium'));
    writeFileSync(join(cwd, 'diarium', 'rules.md'), rules);
  }
  return cwd;
};
const run = (cwd, ...argv) => {
  const env = { HOME: cwd, PATH: [join(cwd, 'stubs'), dirname(process.execPath)].join(delimiter) };
  try { return { code: 0, out: execFileSync(process.execPath, [CLI, ...argv], { cwd, env, encoding: 'utf8', stdio: 'pipe' }) }; }
  catch (e) { return { code: e.status ?? 1, out: (e.stdout || '') + (e.stderr || '') }; }
};
const entries = (cwd) => readdirSync(join(cwd, 'diarium')).filter((f) => f.endsWith('.ust.json')).sort();
const doc = (cwd, f) => JSON.parse(readFileSync(join(cwd, 'diarium', f), 'utf8'));
const seed = (cwd, ref, text = 'a recap of what was understood') => {
  writeFileSync(join(cwd, 'e.md'), text);
  run(cwd, 'closed', ref);
  return run(cwd, 'write', ref, join(cwd, 'e.md'));
};

test('a first entry is genesis; a second chains to it by content hash, not by name', () => {
  const d = mk();
  seed(d, 'a#1', 'first');
  seed(d, 'a#2', 'second');
  const [f1, f2] = entries(d);
  const d1 = doc(d, f1), d2 = doc(d, f2);
  assert.equal(d1.state.provenance?.prev, undefined, 'the first entry must carry no prev');
  assert.ok(d2.state.provenance.prev.startsWith('sha256:'));
  assert.equal(run(d, 'verify').code, 0);
});

test('order comes from the chain: renaming every file changes nothing', () => {
  const d = mk();
  seed(d, 'a#1', 'oldest'); seed(d, 'a#2', 'middle'); seed(d, 'a#3', 'newest');
  const before = run(d, 'read', '--depth', '3').out;
  // Rename into an order that sorts the opposite way. A store that took its order from the filesystem would flip here.
  entries(d).forEach((f, i) => renameSync(join(d, 'diarium', f), join(d, 'diarium', `zz${9 - i}_renamed.ust.json`)));
  assert.equal(run(d, 'verify').code, 0, 'renaming is not tampering');
  assert.equal(run(d, 'read', '--depth', '3').out, before, 'the reading order must be unchanged');
});

test('the whole store relocated still verifies — a seal is not bound to where it sits', () => {
  const d = mk(), d2 = mk();
  seed(d, 'a#1'); seed(d, 'a#2');
  mkdirSync(join(d2, 'diarium'), { recursive: true });
  for (const f of entries(d)) copyFileSync(join(d, 'diarium', f), join(d2, 'diarium', f));
  assert.equal(run(d2, 'verify').code, 0);
});

test('an edited entry fails, and the broken seal is reported before its structural fallout', () => {
  const d = mk();
  seed(d, 'a#1', 'what actually happened'); seed(d, 'a#2');
  const f = entries(d)[0];
  const x = doc(d, f);
  x.state.data.entry.value.text = 'a quieter version';
  writeFileSync(join(d, 'diarium', f), JSON.stringify(x) + '\n');
  const r = run(d, 'verify');
  assert.equal(r.code, 1);
  assert.match(r.out, /seal does NOT verify/);
  const lines = r.out.split('\n').filter((l) => l.includes('•'));
  assert.match(lines[0], /seal does NOT verify/, 'the finding must lead, not its consequences');
});

test('an entry deleted from the middle leaves a gap that verify names', () => {
  const d = mk();
  seed(d, 'a#1'); seed(d, 'a#2'); seed(d, 'a#3');
  unlinkSync(join(d, 'diarium', entries(d)[1]));
  const r = run(d, 'verify');
  assert.equal(r.code, 1);
  assert.match(r.out, /resolves to no entry here/);
});

test('a duplicated entry is a fork, not a silent extra file', () => {
  const d = mk();
  seed(d, 'a#1'); seed(d, 'a#2'); seed(d, 'a#3');
  const f = entries(d)[1];
  copyFileSync(join(d, 'diarium', f), join(d, 'diarium', 'copy_' + f));
  const r = run(d, 'verify');
  assert.equal(r.code, 1);
  assert.match(r.out, /FORK: 2 entries claim the same prev/);
});

test('write refuses to extend a broken store rather than chaining onto damage', () => {
  const d = mk();
  seed(d, 'a#1'); seed(d, 'a#2');
  const f = entries(d)[0];
  const x = doc(d, f);
  x.state.data.entry.value.text = 'tampered';
  writeFileSync(join(d, 'diarium', f), JSON.stringify(x) + '\n');
  const before = entries(d).length;
  const r = seed(d, 'a#3');
  assert.equal(r.code, 1);
  assert.match(r.out, /refusing to extend a broken store/);
  assert.equal(entries(d).length, before, 'nothing may be written while the store is broken');
});

test('the cap declared in rules.md is enforced, and it is the file that decides', () => {
  const d = mk();
  seed(d, 'a#1');
  const rules = join(d, 'diarium', 'rules.md');
  writeFileSync(rules, 'Record one observation.\ncap: 40\n');
  writeFileSync(join(d, 'long.md'), 'x'.repeat(41));
  run(d, 'closed', 'a#2');
  const r = run(d, 'write', 'a#2', join(d, 'long.md'));
  assert.equal(r.code, 1);
  assert.match(r.out, /is 40/);
  writeFileSync(join(d, 'ok.md'), 'x'.repeat(40));
  assert.equal(run(d, 'write', 'a#2', join(d, 'ok.md')).code, 0, 'exactly at the cap must pass');
});

test('a closure owes an entry: status fails until it is discharged', () => {
  const d = mk();
  run(d, 'closed', 'a#7', '--title', 'something closed');
  const owed = run(d, 'status');
  assert.equal(owed.code, 1, 'status is the gate — it must fail while an entry is owed');
  assert.match(owed.out, /a#7/);
  writeFileSync(join(d, 'e.md'), 'what I learned');
  run(d, 'write', 'a#7', join(d, 'e.md'));
  assert.equal(run(d, 'status').code, 0);
});

test('"nothing learned" is recorded structurally, so it can be counted', () => {
  const d = mk();
  writeFileSync(join(d, 'e.md'), 'I no longer hold this task.');
  run(d, 'closed', 'a#1');
  run(d, 'write', 'a#1', join(d, 'e.md'), '--nothing-learned');
  assert.equal(doc(d, entries(d)[0]).state.data.entry.value.learned, 'none');
});

test('the seal carries a durable task reference, and invents nothing when there is no global id', () => {
  const d = mk();
  seed(d, 'PROJ-abc');
  const t = doc(d, entries(d)[0]).state.data.entry.value.task;
  assert.equal(t.ref, 'PROJ-abc');
  assert.equal(t.source, 'tracker-local');
  assert.equal(t.id, undefined, 'no identifier may be fabricated for a tracker that has none');
});

test('a manual report records when it was made without inventing a tracker closure time', () => {
  const d = mk();
  seed(d, 'a#1');
  const v = doc(d, entries(d)[0]).state.data.entry.value;
  assert.ok(Number.isFinite(Date.parse(v.task.reported_at)));
  assert.equal(v.task.closed_at, undefined);
});

test('an empty store reads and verifies without inventing a chain', () => {
  const d = mk();
  const r = run(d, 'read');
  assert.equal(r.code, 0);
  assert.match(r.out, /no entries yet/);
  assert.equal(run(d, 'verify').code, 0);
});

test('a settings.json that does not parse fails loudly instead of being ignored', () => {
  const d = mk();
  run(d, 'scan');
  writeFileSync(join(d, 'diarium', 'settings.json'), '{ not json');
  const r = run(d, 'scan');
  assert.equal(r.code, 1);
  assert.match(r.out, /does not parse/);
});

test('the signing seed is never printed, on any command', () => {
  const d = mk();
  seed(d, 'a#1');
  const s = readFileSync(join(d, '.env'), 'utf8').match(/^DIARIUM_SEED=(\S+)/m)[1];
  for (const argv of [['scan'], ['status'], ['read'], ['verify'], ['render'], []]) {
    assert.ok(!run(d, ...argv).out.includes(s), `the seed leaked into the output of: diarium ${argv.join(' ') || '(no args)'}`);
  }
  writeFileSync(join(d, 'e2.md'), 'second');
  run(d, 'closed', 'a#2');
  assert.ok(!run(d, 'write', 'a#2', join(d, 'e2.md')).out.includes(s), 'the seed leaked into write output');
});

test('every stored entry verifies under the protocol directly, with no diarium involved', async () => {
  const d = mk();
  seed(d, 'a#1'); seed(d, 'a#2');
  const P = await import('ust-protocol');
  for (const f of entries(d)) assert.equal(P.verify(doc(d, f), { context: 'data' }).result, 'VALID:LIGHT');
});

const writeJson = (path, value) => writeFileSync(path, JSON.stringify(value) + '\n');
const configure = (d, fields) => writeJson(join(d, 'diarium', 'settings.json'), { sources: [], cursors: {}, fields });
const readAll = (d) => {
  const result = run(d, 'read', '--depth', 'all', '--json');
  assert.equal(result.code, 0);
  return JSON.parse(result.out);
};

test('setup asks for project rules, never overwrites them and preserves pending work through rejection', () => {
  const d = mk(null);
  const rules = join(d, 'diarium', 'rules.md');
  const pending = join(d, 'diarium', '.pending', 'DEMO-42.json');
  const init = run(d, 'closed', 'DEMO-42');
  assert.equal(init.code, 0);
  assert.match(init.out, /Write your project rules in diarium\/rules\.md/);
  assert.equal(readFileSync(rules, 'utf8'), '');
  const original = readFileSync(pending, 'utf8');
  writeFileSync(join(d, 'note'), 'x'.repeat(800));
  for (const value of ['', ' \t\n', null]) {
    if (value === null) unlinkSync(rules);
    else writeFileSync(rules, value);
    const rejected = run(d, 'write', 'DEMO-42', 'note');
    assert.equal(rejected.code, 1);
    assert.match(rejected.out, /diarium\/rules\.md/);
    assert.equal(readFileSync(pending, 'utf8'), original);
    assert.deepEqual(entries(d), []);
  }
  writeFileSync(rules, 'Describe one observation.\n');
  assert.equal(run(d, 'write', 'DEMO-42', 'note').code, 0);
  assert.deepEqual(Object.keys(readAll(d)[0].state.data), ['entry']);
  assert.ok(!existsSync(pending));
  assert.match(run(d, 'status').out, /cap none/);
  assert.equal(readFileSync(rules, 'utf8'), 'Describe one observation.\n');
  unlinkSync(rules);
  unlinkSync(join(d, 'diarium', 'settings.json'));
  for (const command of ['verify', 'read', 'render']) assert.equal(run(d, command).code, 0);
  assert.equal(readAll(d)[0].state.data.entry.value.text.length, 800);
  assert.ok(!existsSync(rules), 'offline readers must not bootstrap a writer');
});

test('legacy rules stay byte-identical and malformed limits never select a fallback', () => {
  const old = '# Rules\n\ncap: 40\n\n- Keep an observation.\n';
  const d = mk(old), rules = join(d, 'diarium', 'rules.md');
  assert.equal(run(d, 'scan').code, 0);
  assert.equal(run(d, 'status').code, 0);
  assert.equal(readFileSync(rules, 'utf8'), old);
  writeFileSync(join(d, 'note'), 'ok');
  for (const invalid of ['', 'abc', '0', '-1', '3.5', '12more', '9007199254740992', '20\ncap: 30']) {
    writeFileSync(rules, 'Project rules\ncap: ' + invalid + '\n');
    const r = run(d, 'write', 'task', 'note');
    assert.equal(r.code, 1);
    assert.match(r.out, /Invalid cap/);
    assert.deepEqual(entries(d), []);
  }
});

test('one entry can carry its own authorship, references, context and custom captured partitions', async () => {
  const d = mk('Be precise.\ncap: 4\n');
  const meta = {
    author: { model: 'Model A', role: 'reviewer', name: 'River' },
    references: {
      issues: ['example/demo#18'], trackers: ['DEMO-7'], commits: ['abc1234'],
      changelog: ['CHANGELOG.md#v2'], documents: ['docs/decision.md'],
    },
    context: { project: 'demo', version: '2.0', revision: 'abc1234', data: { phase: 'review' } },
    partitions: { review: { verdict: 'repeat', notes: ['second pass'] }, bench: { samples: '12' } },
  };
  writeJson(join(d, 'meta.json'), meta);
  writeFileSync(join(d, 'note'), 'read');
  assert.equal(run(d, 'write', 'DEMO-7', 'note', '--meta', 'meta.json').code, 0);
  const [first] = readAll(d);
  const values = {
    entry: { text: 'read', task: { ref: 'DEMO-7', source: 'tracker-local' } },
    author: meta.author, references: meta.references, context: meta.context, ...meta.partitions,
  };
  assert.deepEqual(first.state.data, Object.fromEntries(
    Object.entries(values).map(([k, value]) => [k, { kind: 'captured', value }])));
  assert.deepEqual(Object.keys(first.state.hashes).sort(), Object.keys(values).sort());
  const P = await import('ust-protocol');
  assert.equal(P.verify(first, { context: 'data' }).result, 'VALID:LIGHT');
  const file = entries(d)[0], bytes = readFileSync(join(d, 'diarium', file), 'utf8');
  const next = run(d, 'write', 'DEMO-8', 'note', '--model', 'Model B', '--role', 'author', '--agent-name', 'Oak', '--nothing-learned');
  assert.equal(next.code, 0);
  const [again, second] = readAll(d);
  assert.deepEqual(again, first);
  assert.equal(readFileSync(join(d, 'diarium', file), 'utf8'), bytes);
  assert.equal(second.state.provenance.prev, P.contentHash(first));
  assert.equal(second.sig.pub, first.sig.pub);
  assert.deepEqual(second.state.data.author.value, { model: 'Model B', role: 'author', name: 'Oak' });
  assert.equal(second.state.data.entry.value.learned, 'none');
  for (const command of ['read', 'render']) {
    const r = run(d, command);
    assert.equal(r.code, 0);
    for (const phrase of ['Declared author', 'Model A', 'reviewer', 'River', 'Model B', 'Oak',
      'Verified LIGHT signing key', P.keyId(first.sig.pub), 'references are unverified', 'review', 'second pass']) {
      assert.ok(r.out.includes(phrase), 'missing field in ' + command + ': ' + phrase);
    }
  }
  first.state.data.review.value.verdict = 'changed';
  writeJson(join(d, 'diarium', file), first);
  for (const args of [['verify'], ['read', '--json'], ['render'], ['write', 'DEMO-9', 'note']]) {
    const refused = run(d, ...args);
    assert.equal(refused.code, 1);
    assert.doesNotMatch(refused.out, /Verified LIGHT signing key/);
  }
  assert.equal(entries(d).length, 2);
});

test('a tampered signature leaves prev intact but cannot authorize a display or an append', () => {
  const d = mk();
  assert.equal(seed(d, 'DEMO-1').code, 0);
  const f = entries(d)[0], x = doc(d, f);
  x.sig.sig = (x.sig.sig.startsWith('A') ? 'B' : 'A') + x.sig.sig.slice(1);
  writeJson(join(d, 'diarium', f), x);
  assert.equal(run(d, 'read').code, 1);
  assert.equal(run(d, 'render').code, 1);
  assert.equal(seed(d, 'DEMO-2').code, 1);
  assert.equal(entries(d).length, 1);
});

test('field policy is enforced on input, including per-partition exceptions, without rewriting history', () => {
  const d = mk();
  assert.equal(seed(d, 'DEMO-1').code, 0);
  const old = readAll(d)[0];
  configure(d, { '*': 'disabled', 'author.model': 'required', 'author.role': 'required' });
  assert.equal(run(d, 'closed', 'DEMO-2').code, 0);
  const write = (...flags) => run(d, 'write', 'DEMO-2', 'e.md', ...flags);
  const valid = ['--model', 'Model A', '--role', 'developer'];
  const before = entries(d);
  for (const [flags, message] of [
    [[], /author.model is required/],
    [['--model', 'A'], /author.role is required/],
    [[...valid, '--agent-name', 'Oak'], /author.name is disabled/],
    [[...valid, '--model', 'B'], /Duplicate write option/],
    [[...valid, '--meta'], /Missing value/],
    [[...valid, '--unknown'], /Unknown write option/],
  ]) {
    const refused = write(...flags);
    assert.equal(refused.code, 1);
    assert.match(refused.out, message);
  }
  for (const obj of [{ context: { project: 'demo' } }, { references: { issues: ['#9'] } }, { partitions: { review: { ok: 'yes' } } }]) {
    writeJson(join(d, 'optional'), obj);
    assert.match(write(...valid, '--meta', 'optional').out, /is disabled/);
  }
  assert.deepEqual(entries(d), before);
  assert.equal(run(d, 'status').code, 1);
  assert.equal(write(...valid).code, 0);
  assert.equal(run(d, 'status').code, 0);
  const [first, second] = readAll(d);
  assert.deepEqual(first, old);
  assert.deepEqual(Object.keys(second.state.data).sort(), ['author', 'entry']);
  configure(d, { '*': 'disabled', 'partitions.review': 'required', 'references.issues': 'optional' });
  assert.match(write().out, /partitions.review is required/);
  writeJson(join(d, 'optional'), { partitions: { review: { ok: 'yes' } }, references: { issues: ['#9'] } });
  assert.equal(write('--meta', 'optional').code, 0);
  assert.equal(readAll(d)[2].state.data.review.value.ok, 'yes');
});

test('reject ambiguous metadata, invalid UST values and policy typos before storing or discharging', () => {
  const d = mk();
  run(d, 'closed', 'DEMO-1');
  writeFileSync(join(d, 'note'), 'short');
  const write = (...flags) => run(d, 'write', 'DEMO-1', 'note', ...flags);
  for (const fields of [null, [], { 'author.rol': 'required' }, { 'context.data': 'maybe' }, { '*': 'required' }, { 'partitions.entry': 'optional' }]) {
    configure(d, fields);
    assert.equal(write().code, 1);
  }
  configure(d, {});
  const bad = [
    null, [], { extra: 'unexpected' }, { author: {} }, { author: { model: '   ' } },
    { author: { role: 'editor\nanother line' } }, { author: { signer: 'not an input' } },
    { author: { model: 'A\u2028B' } }, { author: { role: 'test\u0085line' } }, { author: { name: 'R\u202evi' } },
    { references: { issues: [] } }, { references: { trackers: 'DEMO-1' } },
    { context: { project: 'e\u0301' } }, { context: { data: { phase: false } } },
    { partitions: { sample: { count: 1 } } }, { partitions: { sample: { content: '\uD800' } } },
    { partitions: { sample: [] } }, { partitions: { sample: {} } },
    ...['', 'entry', 'author', 'references', 'context', 'data', 'sig', '__proto__', 'constructor']
      .map((name) => ({ partitions: { [name]: { field: 'overlap' } } })),
  ];
  for (const input of bad) {
    writeJson(join(d, 'meta'), input);
    assert.equal(write('--meta', 'meta').code, 1, 'accepted ' + JSON.stringify(input));
  }
  for (const raw of ['{', '{"author":{"model":"a","\\u006dodel":"b"}}',
    '{"partitions":{"review":{"ok":"yes"},"review":{"ok":"no"}}}']) {
    writeFileSync(join(d, 'meta'), raw);
    assert.equal(write('--meta', 'meta').code, 1);
  }
  writeJson(join(d, 'meta'), { author: { model: 'A' } });
  assert.match(write('--meta', 'meta', '--model', 'B').out, /once/);
  assert.deepEqual(entries(d), []);
  assert.equal(run(d, 'status').code, 1);
  assert.equal(write('--meta', 'meta').code, 0);
  assert.equal(run(d, 'status').code, 0);
});

test('both tracker adapters preserve the reported closure time separately from the writing time', () => {
  const d = mk(), stubs = join(d, 'stubs');
  mkdirSync(stubs);
  const at = '2024-01-02T03:04:05Z';
  const writeStub = (name, body) => writeFileSync(join(stubs, name), '#!/usr/bin/env node\n' + body + '\n', { mode: 0o755 });
  writeStub('gh', `
    if (process.argv[2] === 'issue') console.log(JSON.stringify([{number: 7, closedAt: '${at}', title: 'Synthetic issue'}]));
    else if (process.argv[2] === 'api' && process.argv[3] === 'repos/example/demo/issues/7')
      console.log(JSON.stringify({id: '42', node_id: 'fixture-node'}));
    else process.exit(1);`);
  writeStub('bd', `console.log(JSON.stringify([{id: 'DEMO-8', closed_at: '${at}', title: 'Synthetic task'}]));`);
  const cfg = {
    sources: [{ type: 'github', repo: 'example/demo' }, { type: 'bd', cwd: '.' }],
    cursors: { 'github:example/demo': '2024-01-01T00:00:00Z', 'bd:.': '2024-01-01T00:00:00Z' },
    fields: { 'author.role': 'required' },
  };
  writeJson(join(d, 'diarium', 'settings.json'), cfg);
  assert.match(run(d, 'scan').out, /2 new obligation/);
  assert.match(run(d, 'scan').out, /nothing new/);
  assert.match(run(d, 'status').out, /2 closure/);
  writeFileSync(join(d, 'note'), 'Observed a transition.');
  assert.equal(run(d, 'write', 'DEMO-8', 'note').code, 1);
  for (const ref of ['example/demo#7', 'DEMO-8']) {
    assert.equal(run(d, 'write', ref, 'note', '--role', 'tester').code, 0);
  }
  const [github, local] = readAll(d);
  assert.deepEqual(github.state.data.entry.value.task, {
    ref: 'example/demo#7', source: 'github', id: '42', node_id: 'fixture-node', closed_at: at, closed_via: 'github',
  });
  assert.deepEqual(local.state.data.entry.value.task, {
    ref: 'DEMO-8', source: 'tracker-local', closed_at: at, closed_via: 'bd',
  });
  assert.notEqual(github.state.time.generated_at, at);
  assert.equal(run(d, 'status').code, 0);
  assert.equal(run(d, 'write', 'example/demo#8', 'note', '--role', 'tester').code, 0);
  assert.deepEqual(readAll(d)[2].state.data.entry.value.task, { ref: 'example/demo#8', source: 'github-unresolved' });
});

test('UST shows declared authorship in the diary and quotes the same text without an issue byline', async () => {
  const d = mk(), root = fileURLToPath(new URL('../../../', import.meta.url));
  for (const file of ['rules.md', 'settings.json'])
    copyFileSync(join(root, 'diarium', file), join(d, 'diarium', file));
  const project = JSON.parse(readFileSync(join(d, 'diarium', 'settings.json'), 'utf8'));
  assert.deepEqual(project.sources, []);
  assert.deepEqual(project.fields, { '*': 'disabled', 'author.model': 'required', 'author.role': 'required' });
  assert.equal(run(d, 'closed', 'diary').code, 0);
  const note = join(d, 'note');
  const credit = ['--model', 'Model A', '--role', 'developer'];
  const write = (...args) => run(d, 'write', 'diary', note, ...args);
  writeFileSync(note, 'x'.repeat(561));
  assert.equal(write(...credit).code, 1);
  const text = 'x'.repeat(560);
  writeFileSync(note, text);
  assert.equal(write().code, 1);
  assert.equal(write(...credit, '--agent-name', 'Oak').code, 1);
  assert.equal(write(...credit).code, 0);
  const [record] = readAll(d);
  const P = await import('ust-protocol');
  const hash = P.contentHash(record);
  const tools = join(d, 'tools');
  mkdirSync(tools);
  for (const script of ['diarium-render.mjs', 'recap-render.mjs'])
    copyFileSync(join(root, 'tools', script), join(tools, script));
  symlinkSync(join(root, 'packages'), join(d, 'packages'), 'dir');
  mkdirSync(join(d, 'node_modules', '.bin'), { recursive: true });
  symlinkSync(CLI, join(d, 'node_modules', '.bin', 'diarium'));
  const invoke = (file, ...args) => execFileSync(process.execPath, [join(tools, file), ...args],
    { cwd: d, env: { HOME: d, PATH: dirname(process.execPath) }, encoding: 'utf8', stdio: 'pipe' });
  const md = join(d, 'diarium.md');
  writeFileSync(md, '# Shared diary\n\n<!-- diarium:entries -->\n\n---\n\n');
  invoke('diarium-render.mjs');
  invoke('diarium-render.mjs', '--check');
  const diary = readFileSync(md, 'utf8');
  assert.ok(diary.includes(text) && diary.includes(hash));
  assert.match(diary, /Declared author.*Model A.*developer/);
  assert.match(diary, /Verified LIGHT signing key/);
  writeFileSync(join(d, 'CHANGELOG.md'), '## rc.1 line\n\n| version | 7 | synthetic delivery |\n');
  writeJson(join(tools, 'recap-registry.json'), { first_recapped_round: 7, records: [{ round: 7, issue: 7, content_hash: hash }] });
  invoke('recap-render.mjs');
  const report = invoke('recap-render.mjs', '--issue', '7');
  assert.ok(report.includes('> ' + text + '\n') && report.includes(hash));
  assert.doesNotMatch(report, /Model A|developer|Declared author/);
});

test('S3 counts the entry in the LIGHT limit and preserves the 64-partition head on overflow', () => {
  const d = mk();
  writeFileSync(join(d, 'note'), 'Boundary.');
  const write = (ref, count) => {
    const partitions = Object.fromEntries(Array.from({ length: count }, (_, i) => ['part-' + i, { number: String(i) }]));
    writeJson(join(d, 'input'), { partitions });
    return run(d, 'write', ref, 'note', '--meta', 'input');
  };
  assert.equal(write('DEMO-1', 63).code, 0);
  const [first] = readAll(d);
  assert.equal(Object.keys(first.state.data).length, 64);
  assert.equal(Object.keys(first.state.hashes).length, 64);
  assert.equal(run(d, 'closed', 'DEMO-2').code, 0);
  assert.equal(write('DEMO-2', 64).code, 1);
  assert.deepEqual(readAll(d), [first]);
  assert.equal(run(d, 'status').code, 1);
});

test('S4 two different task references cannot silently consume the same pending filename', () => {
  const d = mk();
  assert.equal(run(d, 'closed', 'sample/one').code, 0);
  assert.equal(run(d, 'closed', 'sample_one').code, 1);
  writeFileSync(join(d, 'note'), 'Still owed.');
  assert.equal(run(d, 'write', 'sample_one', 'note').code, 1);
  assert.equal(run(d, 'status').code, 1);
  assert.equal(run(d, 'write', 'sample/one', 'note').code, 0);
  assert.equal(run(d, 'status').code, 0);
  assert.equal(readAll(d)[0].state.data.entry.value.task.ref, 'sample/one');
});

test('S5 a label stays text inside the Markdown declaration', () => {
  const d = mk();
  writeFileSync(join(d, 'note'), 'Observe.');
  const label = 'A</code> [link](example) | *role*';
  assert.equal(run(d, 'write', 'DEMO-1', 'note', '--model', label).code, 0);
  const rendered = run(d, 'render');
  assert.equal(rendered.code, 0);
  assert.doesNotMatch(rendered.out, /\[link\]|<code>A<\/code>|\*role\*/);
  assert.match(rendered.out, /<code>A&#60;\/code&#62;/);
  assert.equal(readAll(d)[0].state.data.author.value.model, label);
});

test('S6 text-only observations remain readable, while an unrelated valid UST record is refused', async () => {
  const P = await import('ust-protocol');
  const { generateKeyPairSync } = await import('node:crypto');
  const pair = generateKeyPairSync('ed25519');
  const pub = pair.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64url');
  const kid = P.keyId(pub), at = '2024-01-02T03:04:05Z';
  for (const name of ['entry', 'sample']) {
    const d = mk();
    const state = P.buildState({ domain_shard: kid, ust_id: 'ust:20240102.030405', key_id: kid, class: 'observation' },
      { generated_at: at, valid_from: at, valid_to: at },
      { [name]: { kind: 'captured', value: { text: 'Original note.' } } });
    const signed = P.seal(state, pair.privateKey, pub);
    assert.equal(P.verify(signed, { context: 'data' }).result, 'VALID:LIGHT');
    writeJson(join(d, 'diarium', 'original.ust.json'), signed);
    if (name === 'entry') {
      const rendered = run(d, 'render');
      assert.equal(rendered.code, 0);
      assert.match(rendered.out, /Original note\./);
      assert.doesNotMatch(rendered.out, /Declared author|undefined|Task:/);
      assert.equal(seed(d, 'DEMO-2').code, 0);
      const [old, next] = readAll(d);
      assert.deepEqual(old, signed);
      assert.equal(next.state.provenance.prev, P.contentHash(signed));
    } else {
      for (const cmd of ['read', 'verify', 'render']) assert.equal(run(d, cmd).code, 1);
      assert.equal(seed(d, 'DEMO-2').code, 1);
      assert.equal(entries(d).length, 1);
    }
  }
});

test('S4 tracker cursors compare instants across offsets and retain fractional precision', () => {
  const d = mk(), stubs = join(d, 'stubs');
  mkdirSync(stubs);
  const { cursorCase } = JSON.parse(readFileSync(new URL('../vectors.json', import.meta.url), 'utf8'));
  const { input, expected } = cursorCase;
  assert.equal(cursorCase.rule, 'S4');
  const stub = (events) => writeFileSync(join(stubs, 'bd'),
    '#!/usr/bin/env node\nconsole.log(' + JSON.stringify(JSON.stringify(events)) + ');\n', { mode: 0o755 });
  stub(input.events);
  const settings = join(d, 'diarium', 'settings.json');
  const queue = join(d, 'diarium', '.pending');
  const pending = () => readdirSync(queue).map((f) => JSON.parse(readFileSync(join(queue, f), 'utf8')).ref).sort();
  writeJson(settings, { sources: [{ type: 'bd', cwd: '.' }], cursors: { 'bd:.': input.cursor } });
  assert.equal(run(d, 'scan').code, 0);
  assert.deepEqual(pending(), expected.pending);
  assert.equal(JSON.parse(readFileSync(settings, 'utf8')).cursors['bd:.'], expected.cursor);
  for (const f of readdirSync(queue)) unlinkSync(join(queue, f));
  assert.equal(run(d, 'scan').code, 0);
  assert.equal(pending().length, expected.replay);
  stub([{ id: 'DEMO-13', closed_at: '2025-01-01T10:00:00Z' }, { id: 'DEMO-14', closed_at: 'bad' }]);
  assert.match(run(d, 'scan').out, /cursor untouched/);
  assert.equal(JSON.parse(readFileSync(settings, 'utf8')).cursors['bd:.'], expected.cursor);
  assert.deepEqual(pending(), []);
});

test.after(() => { for (const p of stores) rmSync(p, { recursive: true, force: true }); });
