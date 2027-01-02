// SPDX-License-Identifier: Apache-2.0
// @assurance 3 canfail:yes — fixed observations and negative controls, independent of the live registry
import { runDirect, test } from './scenario.mjs';
import { fileURLToPath } from 'node:url';
import { checkInstall, installedInputs } from './candidate-tree.mjs';
import { collect } from './results.mjs';
import { boundary, inventory } from './overlap.mjs';
import { publisherFixture } from './attempts.test.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { altOf } from '../lib/readme-image.mjs';
import { readerIntroduction, observationCases, tableCases, descriptionCases, cardCases, checkVerdicts } from '../lib/read-verdict-guide.mjs';
import { listTools } from '../../packages/ust-mcp/index.mjs';
import { publication, compareSurface, versionRecorded, canResume, versionOrder, deliveryRecord, deliveryState,
  siblingRangeDrift, publishAction, reviewCommand, readerSelector, exampleResult, submittedArtwork,
  verdictCoverage, guideAtEntry, commonEvidence, submissionAction, submissionSteps,
  releaseScope, retainedEvidence, payloadMatches, failedObservation, completeRun, observedFailures, reportedPositions,
  completedPlan, releaseTestCommand, releaseRoute } from './policy.mjs';

const read = (file) => readFileSync(new URL(file, import.meta.url), 'utf8');
const { vectors, verdictCases, fileCases } = JSON.parse(read('vectors.json'));
const rules = {
  S1: publication, S2: compareSurface, S3: versionRecorded, S4: canResume,
  S5: deliveryRecord, S6: deliveryState, S7: siblingRangeDrift, S8: publishAction, S9: reviewCommand,
  S10: readerSelector, S11: exampleResult, S12: submittedArtwork,
  S13: verdictCoverage, S14: guideAtEntry, S15: commonEvidence,
  S16: submissionAction, S17: submissionSteps, S18: releaseScope, S19: retainedEvidence, S20: payloadMatches,
  S21: failedObservation, S22: completeRun, S23: observedFailures, S24: reportedPositions, S25: completedPlan, S26: releaseRoute,
};

for (const { id, rule, input, expected } of vectors) {
  test(rule + ' ' + id, () => assert.deepEqual(rules[rule](input), expected));
}

test('every vector maps to exactly one model, rule and executed implementation, in both directions', () => {
  const model = read('MODEL.md'), spec = read('SPEC.md');
  const ids = vectors.map((v) => v.id);
  assert.equal(new Set(ids).size, ids.length);
  const rows = spec.split('\n').filter((s) => s.startsWith('| [M'));
  assert.deepEqual([...model.matchAll(/^## M(\d+)\./gm)].map((m) => 'S' + m[1]), Object.keys(rules));
  assert.deepEqual([...spec.matchAll(/^## (S\d+)\./gm)].map((m) => m[1]), Object.keys(rules));
  assert.equal(rows.length, Object.keys(rules).length);
  for (const [rule, fn] of Object.entries(rules)) {
    const found = rows.filter((s) => s.startsWith('| [M' + rule.slice(1) + ']'));
    assert.equal(found.length, 1);
    const [, , name, symbol, examples] = found[0].split('|').map((v) => v.trim());
    assert.equal(name, rule);
    assert.equal(symbol, '\x60' + fn.name + '\x60');
    const expected = vectors.filter((v) => v.rule === rule).map((v) => v.id);
    assert.ok(expected.length > 1);
    assert.deepEqual([...examples.matchAll(/\x60([a-z-]+)\x60/g)].map((m) => m[1]), expected);
  }
});

test('a hold cannot excuse different exports at an already published version', () => {
  const { current, latest } = vectors.find((v) => v.id === 'held-exports').input;
  assert.equal(compareSurface({ current, latest: { ...latest, version: current.version }, unpublished: true }).result, 'gap');
  assert.equal(versionOrder('1.0.0', '1.0.0-rc.99'), 1);
  assert.equal(versionOrder('1.0.0-rc.9', '1.0.0-rc.10'), -1);
  assert.equal(versionOrder('0.10.1', '0.10.1'), 0);
});

test('free prose, another version and a non-release section cannot supply a missing row', () => {
  const { name, version } = vectors.find((v) => v.id === 'ordinary-version').input;
  for (const changelog of [
    '## rc.73 line\nSee diarium 0.3.0',
    '## rc.73 line\n| **diarium 0.3.0-beta** | 283 | Handoff |',
    '## Notes\n| **diarium 0.3.0** | 283 | Handoff |',
    '## rc.73 line — unpublished later\n| **diarium 0.3.0** | 283 | Handoff |',
  ]) assert.equal(versionRecorded({ name, version, changelog }), false);
});

test('a lockfile-only round leaves the line intact and a deferral has a review condition', () => {
  const { input, expected } = vectors.find((v) => v.id === 'lockfile-only');
  assert.deepEqual(deliveryRecord({ ...input, changelog: input.changelog.split('\n\n|')[0] }), expected);
  const prose = input.changelog.replace('\n\n', '  \r\n\r\nSee **Delivery** below.\r\n\r\n');
  assert.deepEqual(deliveryRecord({ ...input, changelog: prose }), expected);
  const deferred = vectors.find((v) => v.id === 'deferred-date').input;
  const doc = deferred.changelog;
  const parse = (changelog) => deliveryRecord({ ...deferred, changelog });
  for (const bad of [
    doc.replace('2028-02-29', '2027-02-29'), doc.replace('2028-02-29', 'later'),
    doc.replace(/^- \*\*Impact\*\* .*\n/m, ''), doc.replace(/^- \*\*Reason\*\* .*\n/m, ''),
    doc.replace('github.com/', 'example.org/'),
    doc.replace('issues/189', 'pull/189'), doc.replace('diarium@0.3.0', 'ust-protocol@1.0.0-rc.73'),
    doc.replace('rc.73 line', 'rc.72 line'), doc + '\n\n' + doc.split('\n\n')[1],
    doc + '\n\n' + doc.replace('rc.73 line', 'rc.72 line'),
  ]) assert.equal(parse(bad), null);
  assert.equal(parse(doc.replace('2028-02-29', 'after round 285 passes CI')).review, 'after round 285 passes CI');
});

test('all observed versions and both evidence sets are binding, including the issue and comment', () => {
  const { input } = vectors.find((v) => v.id === 'verified-delivery');
  const report = input.tracker.delivery;
  for (const patch of [
    { issue: '188' }, { comment: '2' }, { provenance: [] }, { install: report.provenance },
    { provenance: report.install }, { install: [...report.install, 'another@1.0.0'] },
  ]) assert.equal(deliveryState({ ...input, tracker: { ...input.tracker, delivery: { ...report, ...patch } } }), 'unverified');
  for (const value of ['lagging', 'pending', 'unknown']) {
    const packages = { ...input.packages, 'diarium@0.3.0': value };
    assert.notEqual(deliveryState({ ...input, packages }), 'verified');
  }
  const active = vectors.find((v) => v.id === 'dry-run').input;
  assert.equal(deliveryState({ ...active, record: { ...active.record, targets: [] } }), 'invalid-record');
  for (const packages of [{ ...active.packages, 'another@1.0.0': 'pending' }, {}])
    assert.equal(deliveryState({ ...active, packages }), 'untracked-version');
});

// Run the actual gate programs with a private PATH and small, real tarballs.
// The local npm substitute knows only the observations supplied by each example.
const npmFixture = [
  '#!/usr/bin/env node',
  "const fs = require('node:fs');",
  "const rows = JSON.parse(fs.readFileSync(__dirname + '/responses.json', 'utf8'));",
  "const command = process.argv.slice(2).filter((s) => !s.startsWith('--')).join(' ');",
  'const row = rows[command];',
  'if (!row) process.exit(9);',
  "if (row.pack) fs.copyFileSync(__dirname + '/' + row.pack, 'fixture.tgz');",
  'else process.stdout.write(row.raw ?? JSON.stringify(row.json));',
  'process.exitCode = row.status ?? 0;',
].join('\n');

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'release-checks-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'bin');
  mkdirSync(bin);
  mkdirSync(join(root, 'tools/release-checks'), { recursive: true });
  for (const file of ['npm-drift-check.mjs', 'version-truth-gate.mjs', 'run-ci-locally.mjs', 'lockfile-record-gate.mjs', 'pending-binding-gate.mjs',
    'release-checks/policy.mjs', 'release-checks/registry.mjs', 'release-checks/observations.mjs']) {
    copyFileSync(new URL('../' + file, import.meta.url), join(root, 'tools', file));
  }
  writeFileSync(join(bin, 'npm'), npmFixture, { mode: 0o700 });
  const reply = {}, workspaces = [];
  const yes = (key, json) => { reply['view ' + key] = { json }; };
  const missing = { status: 1, json: { error: { code: 'E404' } } };
  const packageFiles = (path, pkg, text) => {
    mkdirSync(path, { recursive: true });
    writeFileSync(join(path, 'package.json'), JSON.stringify(pkg));
    writeFileSync(join(path, pkg.bin?.diarium ?? 'index.mjs'), text);
  };
  function add(folder, current, localText, latest, publishedText) {
    const dir = 'packages/' + folder;
    workspaces.push(dir);
    packageFiles(join(root, dir), current, localText);
    const stage = join(root, 'archive', folder);
    packageFiles(join(stage, 'package'), latest, publishedText);
    const pack = folder + '.tgz';
    execFileSync('tar', ['-czf', join(bin, pack), 'package'], { cwd: stage });
    const spec = latest.name + '@' + latest.version;
    reply['pack ' + spec] = { pack };
    reply['view ' + current.name + '@' + current.version + ' version'] =
      current.version === latest.version ? { json: current.version } : missing;
    yes(latest.name + ' versions dist-tags', { versions: [latest.version], 'dist-tags': { latest: latest.version } });
    yes(spec + ' version deprecated', latest.version);
  }

  const core = { name: 'ust-protocol', version: '1.0.0-rc.73', main: './index.mjs' };
  const cli = { name: 'diarium', version: '0.3.0', bin: { diarium: './new.mjs' } };
  const op = { name: '@ust-protocol/operator', version: '0.10.10' };
  add('ust-protocol', core, 'export const added = 1;', { ...core, version: '1.0.0-rc.72' }, 'export const earlier = 1;');
  add('diarium', cli, 'new command', { ...cli, version: '0.2.27', bin: { diarium: './previous.mjs' } }, 'old command');
  add('operator', op, 'export const kept = 1;', op, 'export const kept = 1;');
  yes('ust-protocol@1.0.0-rc.36 version deprecated', { version: '1.0.0-rc.36', deprecated: 'test control' });
  const version = core.version;
  const lock = { version, packages: { '': { version } } };
  for (const dir of workspaces) {
    const pkg = JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8'));
    lock.packages[dir] = { version: pkg.version };
    lock.packages['node_modules/' + pkg.name] = { link: true, resolved: dir };
  }
  writeFileSync(join(root, 'package-lock.json'), JSON.stringify(lock));
  writeFileSync(join(root, 'package.json'), JSON.stringify({ version, workspaces }));
  // The historical checks require twenty rounds and retain the documented duplicate of 67.
  const repo = 'thelabmd/UST-Protocol';
  const issueURL = 'https://github.com/' + repo + '/issues/';
  const tracker = join(root, 'tools/tracker-state.json');
  const saveIssue = (state) => writeFileSync(tracker, JSON.stringify({ repo, issues: { 189: { state } } }));
  saveIssue('OPEN');
  const changelog = ['## rc.73 line — unpublished', '',
    '**Delivery** pending · [#189](' + issueURL + '189)',
    '- **Targets** `ust-protocol@1.0.0-rc.73` · `diarium@0.3.0`', '',
    '| **rc.73**<br>**diarium 0.3.0** | 283 | Handoff |',
    '| **operator 0.10.10** | 239 | Commands |',
    ...Array.from({ length: 20 }, (_, i) => '| **rc.73** | ' + (201 - i) + ' | Body |'),
    '## rc.38 line', '| **rc.38** | 67 | Older |', '## rc.37 line', '| **rc.37** | 67 | Oldest |'].join('\n');
  const change = (text) => writeFileSync(join(root, 'CHANGELOG.md'), text);
  change(changelog);
  function land(folder, latest = true) {
    const dir = join(root, 'packages', folder);
    const pkg = JSON.parse(readFileSync(join(dir, 'package.json')));
    const entry = pkg.bin?.diarium ?? 'index.mjs';
    const stage = join(root, 'sent', folder);
    packageFiles(join(stage, 'package'), pkg, readFileSync(join(dir, entry)));
    const pack = folder + '-sent.tgz';
    execFileSync('tar', ['-czf', join(bin, pack), 'package'], { cwd: stage });
    const id = pkg.name + '@' + pkg.version;
    reply['pack ' + id] = { pack };
    yes(id + ' version', pkg.version);
    yes(id + ' version deprecated', pkg.version);
    const catalog = reply['view ' + pkg.name + ' versions dist-tags'].json;
    catalog.versions.push(pkg.version);
    if (latest) catalog['dist-tags'].latest = pkg.version;
  }
  const run = (file, ...args) => {
    writeFileSync(join(bin, 'responses.json'), JSON.stringify(reply));
    const setup = file === 'pending-binding-gate' ? ['--import', './bin/github.mjs'] : [];
    const r = spawnSync(process.execPath, [...setup, 'tools/' + file + '.mjs', ...args], {
      cwd: root, encoding: 'utf8', timeout: 45_000,
      env: { HOME: root, TMPDIR: root, PATH: [bin, dirname(process.execPath), '/usr/bin', '/bin'].join(delimiter) },
    });
    assert.ifError(r.error);
    return { status: r.status, out: r.stdout + r.stderr };
  };
  return { root, reply, change, changelog, run, missing, saveIssue, land, issueURL, tracker };
}

const drift = 'npm-drift-check', truth = 'version-truth-gate';

test('publisher rejects obsolete and conflicting flags before npm and packs only on dry run', (t) => {
  const { run, line } = publisherFixture(t);
  for (const args of [['--promote'], ['--dry-run', '--promote'], ['--promote', '--dry-run'],
    ['--dry-run', '--dry-run'], ['--dryrun'], ['--tag', 'next']]) {
    const r = run(...args);
    assert.equal(r.status, 1, r.out);
    assert.deepEqual(r.calls, []);
  }
  const dry = run('--dry-run');
  assert.equal(dry.status, 0, dry.out);
  assert.deepEqual(dry.calls.sort(), Object.keys(line).map((n) => 'pack ' + n).sort());
});

test('publisher writes missing versions on latest in order, then repeats without writes', (t) => {
  const { run, line } = publisherFixture(t);
  const missing = ['ust-protocol', 'diarium', '@ust-protocol/cli'];
  for (const n of missing) Object.assign(line[n], { exists: false, current: false });
  const first = run();
  assert.equal(first.status, 0, first.out);
  assert.deepEqual(first.writes, missing.map((n) => 'publish-latest ' + n));
  const retry = run();
  assert.equal(retry.status, 0, retry.out);
  assert.deepEqual(retry.writes, []);
});

test('publisher blocks on a lagging tag, a failed read or a tag that moves during publication', (t) => {
  const { run, line } = publisherFixture(t);
  line['ust-protocol'].current = false;
  Object.assign(line.diarium, { exists: false, current: false });
  const lag = run();
  assert.equal(lag.status, 75, lag.out);
  assert.deepEqual(lag.writes, []);
  line['@ust-protocol/cli'].unknown = true;
  const unknown = run();
  assert.equal(unknown.status, 1, unknown.out);
  assert.deepEqual(unknown.writes, []);
  line['@ust-protocol/cli'].unknown = false;
  line['ust-protocol'].current = true;
  line.diarium.moveEarlierTag = 'ust-protocol';
  const moved = run();
  assert.equal(moved.status, 75, moved.out);
  assert.match(moved.out, /ust-protocol@.*not confirmed on latest/);
  assert.deepEqual(moved.writes, ['publish-latest diarium']);
});

test('read-back retries only reads and stops before publishing the next package', (t) => {
  const { run, line } = publisherFixture(t);
  Object.assign(line['ust-protocol'], { exists: false, current: false, keepOldTag: true });
  Object.assign(line.diarium, { exists: false, current: false });
  const result = run();
  assert.equal(result.status, 75, result.out);
  assert.deepEqual(result.writes, ['publish-latest ust-protocol']);
  const reads = result.calls.slice(result.calls.indexOf(result.writes[0]) + 1);
  assert.ok(reads.length > 2 && reads.every((s) => s === 'view ust-protocol'));
  const retry = run();
  assert.equal(retry.status, 75, retry.out);
  assert.deepEqual(retry.writes, []);
});

// Exercise the real snapshot writer without sending any requests to GitHub.
function bindings({ root, run, issueURL }) {
  mkdirSync(join(root, 'spec'));
  for (const name of ['UST-1.0.md', 'UST-1.0-formal-model.md'])
    writeFileSync(join(root, 'spec', name), '**Binding: pending — UST-Protocol#127**\n'.repeat(2));
  writeFileSync(join(root, 'bin/github.mjs'), `
    import { readFileSync } from 'node:fs';
    const responses = JSON.parse(readFileSync('./bin/github.json'));
    globalThis.fetch = async (url, options) => {
      const base = 'https://api.github.com/repos/thelabmd/UST-Protocol/issues/';
      if (!url.startsWith(base) || options.redirect !== 'error') throw new Error('Unexpected request');
      const fixture = responses[url.slice(base.length)];
      const row = Array.isArray(fixture) ? fixture.shift() : fixture;
      if (row === 'connect-timeout') throw new TypeError('fetch failed', { cause: { code: 'UND_ERR_CONNECT_TIMEOUT' } });
      if (row === 'timeout') throw new DOMException('timeout', 'TimeoutError');
      if (row === 'invalid') return { ok: true, json: async () => { throw new SyntaxError(); } };
      return { ok: !!row, status: row ? 200 : 404, json: async () => row };
    };
  `);
  const open = (id) => ({ html_url: issueURL + id, state: 'open', closed_at: null });
  return (responses = {}) => {
    writeFileSync(join(root, 'bin/github.json'), JSON.stringify({ 127: open(127), 189: open(189), ...responses }));
    return run('pending-binding-gate', '--write');
  };
}

test('refresh rejects an unavailable issue, a pull request or a closed issue without overwriting the snapshot', (t) => {
  const f = fixture(t), refresh = bindings(f);
  const first = refresh();
  assert.equal(first.status, 0, first.out);
  const original = readFileSync(f.tracker, 'utf8');
  assert.equal(JSON.parse(original).issues[189].state, 'OPEN');
  const issue = { html_url: f.issueURL + '189', state: 'open' };
  for (const response of [null, { ...issue, pull_request: {} }, { ...issue, html_url: f.issueURL + '188' },
    { ...issue, state: 'closed' }, { ...issue, state: null }]) {
    assert.equal(refresh({ 189: response }).status, 1);
    assert.equal(readFileSync(f.tracker, 'utf8'), original);
  }
});

test('only a timeout permits one fresh read, never a fallback to the old snapshot', (t) => {
  const f = fixture(t), refresh = bindings(f);
  const open = { html_url: f.issueURL + '189', state: 'open' };
  const retry = refresh({ 189: ['connect-timeout', open] });
  assert.equal(retry.status, 0, retry.out);
  assert.match(retry.out, /Retrying once/);
  const original = readFileSync(f.tracker, 'utf8');
  for (const sequence of [['timeout', 'timeout', open], [null, open], ['invalid', open],
    ['timeout', { ...open, state: 'closed' }]]) {
    const failed = refresh({ 189: sequence });
    assert.equal(failed.status, 1, failed.out);
    assert.equal(readFileSync(f.tracker, 'utf8'), original);
  }
});

test('a partial release still needs an open issue even when the core marker is reconciled', (t) => {
  const { run, change, changelog, land, saveIssue, tracker } = fixture(t);
  change(changelog.replace(/^\*\*Delivery\*\*.*$/m, ''));
  const absent = run(drift);
  assert.equal(absent.status, 1, absent.out);
  assert.match(absent.out, /delivery: invalid-record/);
  change(changelog.replace('pending ·', 'deferred ·').replace('`diarium@0.3.0`',
    '`diarium@0.3.0`\n- **Impact** Missing entries\n- **Reason** More testing\n- **Review** 2000-01-01'));
  const due = run(drift);
  assert.equal(due.status, 0, due.out);
  assert.match(due.out, /review due 2000-01-01/);
  change(changelog);
  land('ust-protocol');
  const interrupted = run(drift);
  assert.equal(interrupted.status, 75, interrupted.out);
  assert.match(interrupted.out, /delivery: partial/);
  saveIssue('CLOSED');
  const blocked = run(drift);
  assert.equal(blocked.status, 1, blocked.out);
  assert.match(blocked.out, /delivery: issue-not-open/);
  change(changelog.replace(' — unpublished', ''));
  assert.equal(run(drift).status, 1);
  saveIssue('OPEN');
  land('diarium', false);
  const stale = run(drift);
  assert.equal(stale.status, 75, stale.out);
  assert.match(stale.out, /delivery: partial/);
  writeFileSync(tracker, 'invalid');
  assert.equal(run(drift).status, 1);
});

test('the reconciled heading and every latest tag still need a matching laboratory report', (t) => {
  const f = fixture(t), refresh = bindings(f);
  f.land('ust-protocol');
  f.land('diarium');
  const published = f.changelog.replace(' — unpublished', '');
  f.change(published);
  const checked = f.run(drift);
  assert.equal(checked.status, 0, checked.out);
  assert.match(checked.out, /delivery: awaiting-evidence/);
  f.change(published.replace('pending ·', 'verified ·').replace('issues/189)', 'issues/189#issuecomment-1)'));
  assert.equal(f.run(drift).status, 1);
  const targets = '`ust-protocol@1.0.0-rc.73` · `diarium@0.3.0`';
  const report = {
    html_url: f.issueURL + '189#issuecomment-1', user: { login: 'thelabmd' },
    body: '**npm provenance verified** ' + targets + '\n**Clean install verified** ' + targets + ' · `@ust-protocol/operator@0.10.10`',
  };
  const write = (patch) => refresh({ 'comments/1': { ...report, ...patch } });
  for (const patch of [{ user: { login: 'another' } }, { html_url: f.issueURL + '188#issuecomment-1' },
    { body: 'Dry run complete.' }, { body: report.body.split('\n')[0] }, { body: report.body + '\n' + report.body }])
    assert.equal(write(patch).status, 1);
  assert.equal(write({ body: report.body.replace('0.3.0', '0.2.27') }).status, 0);
  assert.equal(f.run(drift).status, 1);
  const saved = write({});
  assert.equal(saved.status, 0, saved.out);
  const final = f.run(drift);
  assert.equal(final.status, 0, final.out);
  assert.match(final.out, /delivery: verified/);
  f.reply['view diarium versions dist-tags'].json['dist-tags'].latest = '0.2.27';
  assert.equal(f.run(drift).status, 1);
});

test('a declared hold keeps the measured gap and recognizes a CLI without index.mjs', (t) => {
  const { run, change, changelog } = fixture(t);
  const a = run(drift), b = run(truth);
  assert.equal(a.status, 0, a.out);
  assert.match(a.out, /1 published checked, 2 pending, 0 unverified/);
  assert.equal(b.status, 0, b.out);
  assert.match(b.out, /diarium: CLI only/);
  assert.match(b.out, /2 module\(s\) and 1 command\(s\), 1 command entry file\(s\) changed/);
  assert.match(b.out, /latest lacks 1 observed export/);
  assert.doesNotMatch(b.out, /no capability gap|what a stranger installs IS|unreadable/i);

  change(changelog.replace(' — unpublished', ''));
  const marker = run(drift), gap = run(truth);
  assert.equal(marker.status, 1, marker.out);
  assert.match(marker.out, /line-marker/);
  assert.equal(gap.status, 1, gap.out);
  assert.match(gap.out, /without a declared hold/);
});

test('a failed exact lookup, malformed success or conflicting E404 never adds a pending version', (t) => {
  const { reply, run, missing } = fixture(t);
  const key = 'view @ust-protocol/operator@0.10.10 version';
  for (const observation of [{ status: 1, json: { error: { code: 'EAI_AGAIN' } } }, { raw: 'invalid' }, missing]) {
    reply[key] = observation;
    const r = run(drift);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /0 published checked, 2 pending, 1 unverified/);
  }
});

test('an unpublished workspace version still requires an observable live package and tags', (t) => {
  const { reply, run, missing } = fixture(t);
  const key = 'view diarium versions dist-tags';
  const unavailable = { status: 1, json: { error: { code: 'ETIMEDOUT' } } };
  reply[key] = unavailable;
  for (const gate of [drift, truth]) {
    const failed = run(gate);
    assert.equal(failed.status, 1, failed.out);
    assert.match(failed.out, /1 unverified/);
  }
  reply[key] = { json: { versions: ['0.2.27'], 'dist-tags': {} } };
  assert.equal(run(drift).status, 1);
  reply[key] = { json: { versions: null } };
  for (const gate of [drift, truth]) {
    const malformed = run(gate);
    assert.equal(malformed.status, 1, malformed.out);
    assert.match(malformed.out, /1 unverified/);
    assert.doesNotMatch(malformed.out, /first publication/);
  }
  reply[key] = missing;
  const first = run(truth);
  assert.equal(first.status, 0, first.out);
  assert.match(first.out, /first publication pending/);
  const pending = run(drift);
  assert.equal(pending.status, 0, pending.out);
  assert.match(pending.out, /1 published checked, 2 pending, 0 unverified/);
});

test('deprecation and archive checks remain binding when a release is held', (t) => {
  const { reply, root, run } = fixture(t);
  const k = 'view diarium@0.2.27 version deprecated';
  const clean = reply[k];
  reply[k] = { json: { version: '0.2.27', deprecated: 'retired' } };
  const retired = run(drift);
  assert.equal(retired.status, 1, retired.out);
  assert.match(retired.out, /diarium@latest.*deprecated/);
  reply[k] = { status: 1, raw: '' };
  const failed = run(drift);
  assert.equal(failed.status, 1);
  assert.match(failed.out, /deprecation status unknown/);
  assert.match(failed.out, /1 unverified tag read/);
  reply[k] = clean;
  writeFileSync(join(root, 'packages/operator/index.mjs'), 'changed bytes');
  const changed = run(drift);
  assert.equal(changed.status, 1);
  assert.match(changed.out, /differs from the PUBLISHED artifact.*index.mjs/);
  reply['pack diarium@0.2.27'] = { pack: 'operator.tgz' };
  const wrong = run(truth);
  assert.equal(wrong.status, 1, wrong.out);
  assert.match(wrong.out, /diarium: unverified latest archive/);
});

test('a missing CLI entry file blocks comparison even on a declared hold', (t) => {
  const { root, run } = fixture(t);
  const file = join(root, 'packages/diarium/package.json');
  const cli = JSON.parse(readFileSync(file, 'utf8'));
  cli.bin = './new.mjs';
  writeFileSync(file, JSON.stringify(cli));
  const readable = run(truth);
  assert.equal(readable.status, 0, readable.out);
  assert.match(readable.out, /1 command\(s\), 1 command entry file\(s\) changed/);
  cli.bin = './missing.mjs';
  writeFileSync(file, JSON.stringify(cli));
  const missing = run(truth);
  assert.equal(missing.status, 1, missing.out);
  assert.match(missing.out, /diarium: unverified workspace entry points/);
  assert.match(missing.out, /1 unverified/);
});

test('only a lagging latest tag is recoverable for an immutable published version', (t) => {
  const { reply, run } = fixture(t);
  const pkg = '@ust-protocol/operator';
  const key = 'view ' + pkg + ' versions dist-tags';
  const catalog = reply[key].json;
  for (const [version, expected] of [['0.10.10', 0], ['0.9.9', 75], ['0.10.11', 1]]) {
    catalog.versions = [...new Set(['0.10.10', version])];
    catalog['dist-tags'].latest = version;
    reply['view ' + pkg + '@' + version + ' version deprecated'] = { json: version };
    const r = run(drift);
    assert.equal(r.status, expected, r.out);
    if (expected) assert.match(r.out, /differs from the released version/);
  }
});

test('the lock gate detects range-only drift even with correct versions and links', (t) => {
  const { root, run } = fixture(t);
  const file = join(root, 'package-lock.json');
  const lock = JSON.parse(readFileSync(file, 'utf8'));
  const dir = 'packages/diarium', name = 'ust-protocol';
  const manifest = join(root, dir, 'package.json');
  const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
  pkg.dependencies = { [name]: '^1.0.0-rc.73' };
  writeFileSync(manifest, JSON.stringify(pkg));
  lock.packages[dir].dependencies = pkg.dependencies;

  function checkRecord(edit, diagnostic) {
    const copy = structuredClone(lock);
    edit(copy.packages);
    const bytes = JSON.stringify(copy);
    writeFileSync(file, bytes);
    const result = run('lockfile-record-gate');
    assert.equal(result.status, diagnostic ? 1 : 0, result.out);
    if (diagnostic) assert.match(result.out, diagnostic);
    assert.equal(readFileSync(file, 'utf8'), bytes);
  }
  checkRecord((p) => { p[dir].dependencies[name] = '^1.0.0-rc.72'; }, /diarium: stale dependencies\[ust-protocol\]/);
  checkRecord((p) => { delete p[dir].dependencies; }, /diarium: missing dependencies\[ust-protocol\]/);
  checkRecord((p) => { p[dir].dependencies['@ust-protocol/operator'] = '*'; }, /extra dependencies\[@ust-protocol\/operator\]/);
  checkRecord((p) => { p[''].devDependencies = { diarium: '*' }; }, /root: extra devDependencies\[diarium\]/);
  checkRecord(() => {});
});

test('a matching lock record cannot supply the missing changelog evidence for either 0.x workspace', (t) => {
  const { run, change, changelog } = fixture(t);
  change(changelog.replace('diarium 0.3.0', 'operator 0.3.0').replace('operator 0.10.10', 'operator 0.10.100'));
  const locked = run('lockfile-record-gate'), immutable = run(drift);
  assert.equal(locked.status, 0, locked.out);
  assert.equal(immutable.status, 0, immutable.out);
  const failed = run(truth);
  assert.equal(failed.status, 1, failed.out);
  assert.match(failed.out, /2 versions have no CHANGELOG row/);
  assert.match(failed.out, /diarium@0\.3\.0/);
  assert.match(failed.out, /@ust-protocol\/operator@0\.10\.10/);
});

test('a stale published marker is recoverable only when artifact checks succeed', (t) => {
  const { root, reply, run, change, changelog } = fixture(t);
  const pkg = join(root, 'packages/ust-protocol/package.json');
  const current = JSON.parse(readFileSync(pkg, 'utf8'));
  current.version = '1.0.0-rc.72';
  writeFileSync(pkg, JSON.stringify(current));
  writeFileSync(join(root, 'packages/ust-protocol/index.mjs'), 'export const earlier = 1;');
  reply['view ust-protocol@1.0.0-rc.72 version'] = { json: current.version };
  const published = changelog.replaceAll('rc.73', 'rc.72');
  change(published.replace(' — unpublished', ''));
  const aligned = run(drift);
  assert.equal(aligned.status, 0, aligned.out);
  const alignment = run(truth);
  assert.equal(alignment.status, 0, alignment.out);
  assert.match(alignment.out, /latest lacks 0 observed export/);
  const file = join(root, 'packages/diarium/package.json');
  const cli = JSON.parse(readFileSync(file, 'utf8'));
  cli.bin.extra = cli.bin.diarium;
  writeFileSync(file, JSON.stringify(cli));
  const partial = run(truth);
  assert.equal(partial.status, 75, partial.out);
  assert.match(partial.out, /without a declared hold/);
  const available = reply['view @ust-protocol/operator versions dist-tags'];
  reply['view @ust-protocol/operator versions dist-tags'] = { status: 1, raw: '' };
  const failed = run(truth);
  assert.equal(failed.status, 1, failed.out);
  assert.match(failed.out, /unverified registry metadata/);
  reply['view @ust-protocol/operator versions dist-tags'] = available;
  change(published);
  const stale = run(drift);
  assert.equal(stale.status, 75, stale.out);
  assert.match(stale.out, /line-marker/);
  writeFileSync(join(root, 'packages/ust-protocol/index.mjs'), 'unexpected change');
  const changed = run(drift);
  assert.equal(changed.status, 1, changed.out);
  assert.match(changed.out, /differs from the PUBLISHED artifact/);
});

test('recovery distinguishes a measured mid-release gap from an incomplete read in the very same check', (t) => {
  const { root, reply, run } = fixture(t);
  mkdirSync(join(root, '.github/workflows'), { recursive: true });
  const steps = '      - name: fixture\n        run: true\n'.repeat(20);
  writeFileSync(join(root, '.github/workflows/ci.yml'),
    steps + '      - name: version truth\n        run: npm run test:version-truth\n');
  reply['run test:version-truth'] = { status: 75, raw: 'mid-release' };
  assert.equal(run('run-ci-locally').status, 1);
  const allowed = run('run-ci-locally', '--resume');
  assert.equal(allowed.status, 0, allowed.out);
  assert.match(allowed.out, /1 mid-release gate\(s\) tolerated/);
  assert.doesNotMatch(allowed.out, /Every local workflow check passed/);
  reply['run test:version-truth'] = { status: 1, raw: 'unverified' };
  assert.equal(run('run-ci-locally', '--resume').status, 1);
});

// Run the real gate on private copies of both instruction surfaces. Read-only
// references keep the registry and the independent parity run identical to CI.
function reviewFixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'ust-brief-'));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const resolve = (path) => new URL('../../' + path, import.meta.url);
  const gate = 'tools/audit-claims-gate.mjs', brief = 'docs/AUDIT.md', entry = 'packages/ust-mcp/server.mjs';
  const paths = [gate, brief, entry, 'tools/release-checks/policy.mjs', 'packages/ust-mcp/package.json'];
  for (const path of paths) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    copyFileSync(resolve(path), join(root, path));
  }
  for (const path of ['CHANGELOG.md', 'vectors', 'tools/docs-verifier-parity.mjs',
    'packages/ust-mcp/index.mjs', 'packages/ust-protocol', 'packages/ust-web-signer', 'packages/ust-operator']) {
    symlinkSync(resolve(path), join(root, path));
  }
  const doc = read('../../' + brief), server = read('../../' + entry);
  function run(text, write = false, source = server) {
    writeFileSync(join(root, brief), text);
    writeFileSync(join(root, entry), source);
    const p = spawnSync(process.execPath, [gate, ...(write ? ['--write'] : [])], {
      cwd: root, encoding: 'utf8', env: { HOME: root, TMPDIR: root, CI: 'true' }, timeout: 30000,
    });
    assert.ifError(p.error);
    return { status: p.status, output: p.stdout, text: readFileSync(join(root, brief), 'utf8') };
  }
  return { doc, server, run };
}

test('review instructions must select the measured checkout even when its tool count is correct', (t) => {
  const { doc, server, run } = reviewFixture(t);
  const good = run(doc);
  assert.equal(good.status, 0, good.output);
  const controls = [
    ['git rev-parse HEAD', 'git branch --show-current', /checkout commands/],
    ['npm ci', 'npm install', /checkout commands/],
    ['npm run test:mcp-live', 'npx -y @ust-protocol/mcp@latest', /tests commands/],
    ['ust-protocol@latest', 'ust-protocol@rc', /archives commands/],
    ['@ust-protocol/mcp@latest', '@ust-protocol/mcp@rc', /archives commands/],
    ['@ust-protocol/web-signer@latest', '@ust-protocol/web-signer@rc', /archives commands/],
    ['**Checkout**', '**Checkout**\n\nUse `npx -y ust-mcp@rc`.', /untracked package instruction/],
    ['**Published archives**', 'Vectors (26), 56 checks.\n\n**Published archives**', /measured figures/],
    ['`@ust-protocol/operator`', '`@ust-protocol/operator`, unpublished', /operator toolkit/],
  ];
  for (const [from, to, reason] of controls) {
    const changed = doc.replace(from, to);
    assert.notEqual(changed, doc);
    const result = run(changed, true);
    assert.equal(result.status, 1, from);
    assert.match(result.output, reason);
    assert.equal(result.text, changed);
  }
  const bad = run(doc, false, server.replace('node packages/ust-mcp/server.mjs', 'npx ust-mcp@rc'));
  assert.equal(bad.status, 1);
  assert.match(bad.output, /packaged MCP example/);
});

test('review measurements have unique positions and only measured quantities can be regenerated', (t) => {
  const { doc, run } = reviewFixture(t);
  const claim = doc.match(/\*\*(\d+) MCP tools\*\*/);
  assert.ok(claim);
  const wrong = doc.replace(claim[0], '**1 MCP tools**');
  assert.equal(run(wrong).status, 1);
  const fixed = run(wrong, true);
  assert.equal(fixed.status, 0, fixed.output);
  assert.equal(fixed.text, doc);
  for (const line of [claim[0], `**${claim[1]} unsupported findings**`]) {
    const invalid = wrong.replace('**1 MCP tools**', '$&\n' + line);
    const result = run(invalid, true);
    assert.equal(result.status, 1);
    assert.match(result.output, /exactly one MCP tools|unmeasured numeric claim/);
    assert.equal(result.text, invalid);
  }
  const unowned = doc.replace(claim[0], `$&\n**${claim[1]} other tools**`);
  assert.equal(run(unowned).status, 1);
});

// Exercise the packaged entry point. Replace fetch before importing it, so even
// the real update path runs without contacting npm or changing an installation.
test('MCP reports the checkout tools and suggests only its own observed latest version', () => {
  const { name, version } = JSON.parse(read('../../packages/ust-mcp/package.json'));
  const major = Number(version.split('.')[0]);
  const next = `${major + 1}.0.0-rc.12`, other = `${major + 2}.0.0`;
  const request = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: {
      protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'review', version: '1' },
    } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  ].map((v) => JSON.stringify(v) + '\n').join('');
  function probe(tags, env = {}, ok = true) {
    const script = `
      globalThis.fetch = async (url) => {
        console.error('observed ' + url);
        const answer = ${JSON.stringify(tags)};
        if (answer === null) throw new Error('offline');
        return { ok: ${ok}, json: async () => answer };
      };
      await import('./server.mjs');`;
    const p = spawnSync(process.execPath, ['--input-type=module', '--eval', script], {
      cwd: new URL('../../packages/ust-mcp/', import.meta.url), input: request, encoding: 'utf8', env, timeout: 15000,
    });
    assert.ifError(p.error);
    assert.equal(p.status, 0);
    const replies = p.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(replies.find((r) => r.id === 1)?.result?.serverInfo?.version, version);
    const names = (tools) => tools.map(({ name }) => name).sort();
    assert.deepEqual(names(replies.find((r) => r.id === 2).result.tools), names(listTools()));
    const reads = [...p.stderr.matchAll(/^observed (.+)$/gm)].map((m) => m[1]);
    assert.deepEqual(reads, env.CI || env.NO_UPDATE_CHECK ? [] : [
      'https://registry.npmjs.org/-/package/@ust-protocol%2Fmcp/dist-tags',
    ]);
    return p.stderr.split('\n').filter((s) => /update available|npm i/.test(s));
  }
  const notice = probe({ latest: next, rc: other, next: other });
  assert.equal(notice.length, 1);
  assert.ok(notice[0].includes(`${name} update available: ${version} → ${next}`));
  assert.ok(notice[0].endsWith(`(run: npm i -g ${name}@${next})`));
  for (const tags of [{ latest: version, rc: other }, { rc: other }, { latest: '0.0.1' },
    { latest: next + ' extra' }, { latest: [next] }, { latest: '0' + next }, null]) {
    assert.deepEqual(probe(tags), []);
  }
  assert.deepEqual(probe({ latest: next }, {}, false), []);
  assert.deepEqual(probe({ latest: next }, { NO_UPDATE_CHECK: '1' }), []);
  assert.deepEqual(probe({ latest: next }, { CI: 'true' }), []);
});

test('the byte comparison detects stale Git input even with a freshly rendered working file', () => {
  const panel = Buffer.from('new panel');
  const same = indexed => submittedArtwork({ expected: panel, indexed, working: panel });
  assert.equal(same(Buffer.from(panel)), true);
  assert.equal(same(undefined), false);
  assert.equal(same(Buffer.from('old panel')), false);
});

test('the reference verdict controls agreement between the program and the page', () => {
  const { input } = vectors.find(v => v.id === 'shared-mistake');
  assert.equal(exampleResult(input), false);
  assert.equal(exampleResult({ ...input, output: input.expected, printed: input.expected }), true);
});

// #191. Use the actual submitted files as the positive controls. Change a single
// relation, or the same relation everywhere, without deriving answers from the page.
const guideRoot = read('../../README.md');
const guidePackage = read('../../packages/ust-protocol/README.md');
const guideSvg = suffix => read('../../.github/ust-tiers' + suffix + '.svg');
const guideDesc = svg => svg.match(/<desc\b[^>]*>([\s\S]*?)<\/desc>/)[1];
const swapTiers = text => text.replace(/VALID:(?:HIGH|TOP)/g, verdict =>
  verdict === 'VALID:HIGH' ? 'VALID:TOP' : 'VALID:HIGH');

for (const [view, page] of [['root', guideRoot], ['package', guidePackage]]) {
  test(view + ' verdicts follow named axes, including the two different HIGH cases', () => {
    const matches = text => verdictCoverage({ expected: verdictCases, observed: tableCases(text) });
    assert(matches(page));
    assert(!matches(swapTiers(page)));
    const flipped = page.replace(/\| `corroborated` \|/g, '| `authoritative` |')
      .replace(/\| `authoritative` \| `VALID:HIGH` \| `VALID:TOP`/, '| `corroborated` | `VALID:HIGH` | `VALID:TOP`');
    assert(!matches(flipped), 'labels swapped but all six verdicts still present');
    assert(!matches(page.replace('`unproven` | `anchored`', '`anchored` | `unproven`')));
    assert.throws(() => matches(page.replace(/<!-- ust:verdict-table -->[\s\S]*?<!-- \/ust:verdict-table -->/, '')));
  });
}

test('consistent mistakes in both tables, visible panels and accessible descriptions still fail', () => {
  const views = [
    [guideRoot, tableCases], [guidePackage, tableCases],
    [altOf(guideRoot, 'ust-tiers'), descriptionCases],
    ...['', '-light'].flatMap(s => [[guideSvg(s), cardCases], [guideDesc(guideSvg(s)), descriptionCases]]),
  ];
  for (const [text, parse] of views) {
    checkVerdicts(verdictCases, parse(text), 'original');
    const changed = parse(swapTiers(text));
    assert.throws(() => checkVerdicts(verdictCases, changed, 'swapped'), /swapped disagrees/);
  }
});

test('moving an accurate evidence label across SVG cards changes its meaning', () => {
  const svg = guideSvg('');
  const moved = svg.replace(/<text x="[\d.]+" y="([\d.]+)"([^>]*)>authoritative \+ anchored</,
    '<text x="340" y="$1"$2>authoritative + anchored<');
  assert.throws(() => checkVerdicts(verdictCases, cardCases(moved), 'moved'), /disagrees/);
});

test('first use survives emphasis and edited prose, including direct entry from the outline', () => {
  assert(readerIntroduction(guideRoot));
  const heading = '## ●  Verify two documents';
  const link = '[Read the results](#understand-the-result)';
  const example = 'The first document earns VALID:LIGHT.';
  const table = '### Understand the result\n\n| Identity / time | `unproven` | `anchored` |';
  const page = [heading, link, example, table].join('\n\n');
  const formatted = page.replace(heading, '## ●  Verify **two** documents')
    .replace(link, 'Before you start, ' + link + '.').replace(example, 'Expected result: `VALID:LIGHT`.');
  assert(readerIntroduction(formatted).includes('Before you start'));
  const absent = page.replace(link, '');
  for (const changed of [
    absent, absent.replace(heading, link + '\n\n' + heading),
    absent.replace(example, example + '\n' + link),
    page.replace(link, '[Read](#wrong-target)'),
    page.replace(link, '<!-- ' + link + ' -->'),
    page.replace(link, '`' + link + '`'),
    page.replace(link, '![diagram](#understand-the-result)'),
    page.replace(link, '\n```md\n' + link + '\n```\n'),
    'Compare HIGH and TOP.\n\n' + page,
    page.replace('### Understand the result', '### Understand the result\n\n### Something else'),
    page + '\n## Understand the result\n',
  ]) assert.throws(() => readerIntroduction(changed), /verdict guide|guide link/);
});

test('the card heading and axis order belong to the claim', () => {
  const panel = guideSvg('');
  const summary = guideDesc(panel);
  const caption = 'signature · name binding';
  const claims = [
    [cardCases, panel.replace(summary, ''), 'identity + time', 'time + identity'],
    [cardCases, panel, caption, 'signature · time anchor'],
    [descriptionCases, summary, 'identity + time', 'time + identity'],
    [descriptionCases, summary, 'signature, name binding', 'signature, authority'],
  ];
  for (const [parse, source, before, after] of claims) {
    const changed = source.replace(before, after);
    assert.notEqual(changed, source);
    assert.throws(() => parse(changed), /evidence axes|summary disagrees/);
  }
});

test('one anchored publisher witness cannot establish authoritative identity', () => {
  const intro = readerIntroduction(guideRoot);
  const anchored = verdictCases.filter(([, t, level]) => t === 'anchored' && level !== 'LIGHT');
  const matches = text => verdictCoverage({ expected: anchored, observed: observationCases(text) });
  assert(matches(intro));
  assert(!matches(intro.replace('identity: corroborated', 'identity: authoritative')));
  assert(!matches(intro.replace('identity: authoritative', 'identity: corroborated')));
  assert(!matches(intro.replace('time: anchored', 'time: unproven')));
  assert.throws(() => matches(intro.replace('`identity: corroborated`', 'no information')), /one value/);
});

test('the package reader sees a working link before the example prints any tiers', () => {
  const section = text => readerIntroduction(text, 'verify-a-document');
  assert.match(section(guidePackage), /#trust-tiers/);
  const link = '[Table](#trust-tiers)';
  const example = '```js\n// VALID:HIGH\n```';
  const page = ['## Verify a document', link, example, '## Trust tiers', '| Identity / time | A | B |'].join('\n\n');
  assert(section(page));
  assert.throws(() => section(page.replace(link, '').replace(example, example + '\n' + link)), /verdict guide/);
});

test('an early test run cannot move live evidence or omit a gate', () => {
  const tests = releaseTestCommand;
  const workflow = read('../../.github/workflows/ci.yml');
  const actual = [...workflow.matchAll(/^\s*(?:-\s*)?run:\s*(.+?)\s*$/gm)].map(m => m[1]);
  assert.equal(actual[boundary(actual)], tests);
  const entry = read('suite.mjs');
  assert.ok(releaseRoute({ commands: actual, entry }));
  assert.ok(!releaseRoute({ commands: actual, entry: entry.replace("import './checks.test.mjs';", '') }));
  assert.ok(!releaseRoute({ commands: actual.filter(cmd => cmd !== tests), entry }));
  assert.throws(() => boundary(actual.map(cmd => cmd === tests
    ? 'node --test tools/release-checks/checks.test.mjs' : cmd)), /Expected one/);
  const drift = 'node tools/npm-drift-check.mjs', truth = 'npm run test:version-truth';
  const order = ['first', tests, drift, 'next', truth];
  assert.equal(boundary(order), 1);
  for (const cmd of [tests, drift, truth]) {
    assert.throws(() => boundary(order.filter(item => item !== cmd)), /Expected one/);
    assert.throws(() => boundary([...order, cmd]), /Expected one/);
  }
  assert.throws(() => boundary([drift, tests, truth]), /must follow/);
  assert.throws(() => boundary([truth, tests, drift]), /must follow/);
});

test('only native terminal successes count towards the release plan', async () => {
  const entry = fileURLToPath(new URL('suite.mjs', import.meta.url));
  const file = fileURLToPath(new URL('scenario.mjs', import.meta.url));
  const name = 'UST release controls';
  const pass = { type: 'test:pass', data: { file, name: 'one', nesting: 1, testNumber: 1 } };
  const plan = { type: 'test:plan', data: { file: entry, nesting: 1, count: 1 } };
  const suite = { type: 'test:pass',
    data: { file: entry, name, nesting: 0, testNumber: 1, details: { type: 'suite' } } };
  const root = { type: 'test:plan', data: { count: 1, nesting: 0 } };
  const success = { type: 'test:summary', data: { success: true } };
  const full = [pass, plan, suite, root];
  assert.deepEqual(await collect(full), { passed: ['one'], plan: 1, suite: name, roots: 1 });
  assert.deepEqual(await collect([pass, plan, suite, success, root, success]), await collect(full));
  const refuse = events => assert.rejects(collect(events), /incomplete/);
  const alter = (event, change) => ({ ...event, data: { ...event.data, ...change } });
  for (const event of full) {
    await refuse(full.filter(item => item !== event));
    await refuse(full.flatMap(item => item === event ? [item, item] : [item]));
  }
  for (const change of [{ skip: true }, { todo: '' }, { nesting: 2 }, { nesting: 0 }, { file: undefined },
    { file: entry }, { testNumber: 2 }, { details: { type: 'suite' } }])
    await refuse([alter(pass, change), plan, suite, root]);
  for (const change of [{ skip: '' }, { todo: true }, { name: 'another' }, { nesting: 1 },
    { file }, { testNumber: 2 }, { details: {} }])
    await refuse([pass, plan, alter(suite, change), root]);
  for (const change of [{ count: 0 }, { count: '1' }, { count: 2 }, { nesting: 0 }, { file }])
    await refuse([pass, alter(plan, change), suite, root]);
  for (const change of [{ count: 0 }, { count: '1' }, { count: 2 }, { nesting: 1 }])
    await refuse([pass, plan, suite, alter(root, change)]);
  for (const events of [[pass, root], [pass, suite, plan, root], [pass, plan, root, suite],
    [pass, plan, { type: 'test:fail' }, success, root, success],
    [pass, { type: 'test:stdout', data: { message: 'ok 1 - ' + name } }, root],
    [pass, plan, { type: 'test:diagnostic', data: { message: name } }, root],
    [...full, { type: 'test:fail' }], [...full, { type: 'test:summary', data: { success: false } }]])
    await refuse(events);
});

test('the workflow entry requires test bodies and terminal successes outside the suite', t => {
  const root = mkdtempSync(join(tmpdir(), 'release-plan-'));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const dir = join(root, 'tools/release-checks');
  mkdirSync(dir, { recursive: true });
  for (const name of ['candidate-tree', 'overlap', 'policy', 'required', 'results', 'scenario', 'suite'])
    writeFileSync(join(dir, name + '.mjs'), read(name + '.mjs'));
  writeFileSync(join(dir, 'SPEC.md'), '| [M1](model) | S1 | rule | `example` |');
  writeFileSync(join(dir, 'cases.json'), '{"attempts":["first"],"checks":["second"]}');
  const prefix = "import { test } from './scenario.mjs'; test('first', () => {}); test('S1 example', () => {});";
  const run = (source, status) => {
    writeFileSync(join(dir, 'checks.test.mjs'), source);
    const child = spawnSync(process.execPath, releaseTestCommand.split(' ').slice(1), {
      cwd: root, encoding: 'utf8', env: { HOME: root, TMPDIR: root }, timeout: 30_000,
    });
    assert.ifError(child.error);
    assert.equal(child.signal, null);
    assert.equal(child.status, status, child.stdout + child.stderr);
    return child.stdout;
  };
  assert.match(run(prefix + "test('second', () => {});", 0), /^    ok 3 - second/m);
  run(prefix + "test('second', async () => { await Promise.resolve(); });", 0);
  run('', 1);
  run("process.exit(0);", 1);
  const native = prefix.replace('./scenario.mjs', 'node:test');
  run(native + "test('second');", 1);
  run(native + "test('second'); import { after } from 'node:test'; " +
    "after(async () => { await new Promise(r => setTimeout(r, 60)); process.exit(0); });", 1);
  run(prefix + "test('second', t => t.todo());", 1);
  run(prefix + "test('second', t => { t.todo(); throw new Error('unfinished'); });", 1);
  run(prefix + "test('second', t => t.skip());", 1);
  run(prefix + "test('second', () => process.exit(0));", 1);
  run(prefix + "test('second', function* () { throw Error('unreached'); });", 1);
  run(prefix + "test('second', async function* () { throw Error('unreached'); });", 1);
  run(prefix + "test('second', () => [Promise.resolve()]);", 1);
  run(prefix + "test('second', async () => false);", 1);
  run(prefix + "test('second', async () => { await Promise.reject(Error('control')); });", 1);
  run(prefix + "test('second', (t, done) => done());", 1);

  // A file hook can still stop the worker after every case and the suite
  // have passed. Vary only the end of the file, including a normal drain.
  const endings = {
    settled: 'return;',
    'explicit-zero': 'process.exit(0);',
    nonzero: 'process.exitCode = 7;',
    'failed-hook': "throw Error('control');",
  };
  assert.deepEqual(fileCases.map(item => item.finish), Object.keys(endings));
  for (const { finish, expectedExit } of fileCases) {
    const tap = run(prefix + "test('second', () => {}); import { after } from 'node:test'; " +
      'after(async () => { await new Promise(r => setTimeout(r, 60)); ' + endings[finish] + ' });', expectedExit);
    assert.match(tap, /^    ok 3 - second/m);
    assert.match(tap, /^ok 1 - UST release controls/m);
  }

  // The cases finish before the enclosing suite. Interrupt its last check
  // after delivery of the individual passes. Neither summary nor exit is proof.
  const source = read('scenario.mjs');
  const stop = source.replace('after(() => {', 'after(async () => { ' +
    'await new Promise(r => setTimeout(r, 60)); process.exit(0);');
  assert.notEqual(stop, source);
  writeFileSync(join(dir, 'scenario.mjs'), stop);
  assert.match(run(prefix + "test('second', () => {});", 1), /^    ok 3 - second/m);
});

test('the observed candidate and the reviewed list must both match', () => {
  const expected = inventory(fileURLToPath(new URL('../../', import.meta.url)));
  const report = { run: 'fresh', start: 'A', end: 'A', suite: 'UST release controls', roots: 1,
    plan: expected.length, passed: expected.slice() };
  const input = { run: 'fresh', checkout: 'A', expected, report };
  assert.ok(expected.length > vectors.length);
  assert.ok(completeRun(input));
  assert.ok(!completeRun({ ...input, run: 'other' }));
  assert.ok(!completeRun({ ...input, checkout: 'B' }));
  report.passed[0] = report.passed[1];
  assert.ok(!completeRun(input));
});

test('ordinary overlap cannot be combined with release or recovery', t => {
  const { root } = fixture(t);
  mkdirSync(join(root, '.github/workflows'), { recursive: true });
  writeFileSync(join(root, '.github/workflows/ci.yml'), '      - run: true\n'.repeat(20));
  for (const arg of ['--release', '--resume', '--dry-run']) {
    const child = spawnSync(process.execPath, ['tools/run-ci-locally.mjs', '--overlap', arg],
      { cwd: root, encoding: 'utf8', env: { HOME: root, TMPDIR: root } });
    assert.ifError(child.error);
    assert.equal(child.status, 1);
    assert.match(child.stderr, /ordinary local CI only/);
  }
});

test('an offline copy refuses installations that require build steps', t => {
  const root = mkdtempSync(join(tmpdir(), 'install-check-'));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const save = (file, value) => writeFileSync(join(root, file), JSON.stringify(value));
  const pkg = { workspaces: [] }, packages = { '': {} };
  save('package.json', pkg);
  save('package-lock.json', { packages });
  assert.doesNotThrow(() => checkInstall(root));
  save('package-lock.json', { packages: { ...packages, 'node_modules/example': { hasInstallScript: true } } });
  assert.throws(() => checkInstall(root), /Unsupported/);
  save('package-lock.json', { packages });
  save('package.json', { ...pkg, scripts: { postinstall: 'false' } });
  assert.throws(() => checkInstall(root), /ordinary build/);
});

// Preserve state between two tests. Running them in separate processes would
// conceal the failure when the second test must notice the first one's write.
test('the ordinary mirror and the overlap reject the same process-local failure', t => {
  const temp = mkdtempSync(join(tmpdir(), 'ci-order-'));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const root = join(temp, 'source'), bin = join(temp, 'bin');
  mkdirSync(bin);
  const env = { HOME: temp, TMPDIR: temp, PATH: [bin, dirname(process.execPath), '/usr/bin', '/bin'].join(delimiter) };
  const git = (...args) => execFileSync('git', args, { cwd: root, env, stdio: 'pipe' });
  execFileSync('git', ['clone', '--local', '--shared', '--no-checkout', '--quiet',
    fileURLToPath(new URL('../../', import.meta.url)), root], { env, stdio: 'pipe' });

  // A dependency-free fixture. A different install command, a network call
  // or an attempt to publish must fail before reaching any real npm.
  writeFileSync(join(bin, 'npm'), [
    '#!/bin/sh', 'case "$*" in',
    '  "ci --offline --ignore-scripts --no-audit --no-fund"|"run test:version-truth") exit 0 ;;',
    '  *) exit 91 ;;', 'esac', '',
  ].join('\n'), { mode: 0o700 });
  const put = (path, body) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), body);
  };
  const dir = 'tools/release-checks/', runner = 'tools/run-ci-locally.mjs';
  const controls = dir + 'checks.test.mjs';
  for (const path of [runner, ...['candidate-tree', 'observations', 'overlap', 'policy', 'registry', 'required', 'results', 'scenario', 'suite'].map(f => dir + f + '.mjs')])
    put(path, read('../../' + path));
  put('package.json', '{"workspaces":[]}');
  put('package-lock.json', '{"packages":{"":{}}}');
  put('tools/npm-drift-check.mjs', 'process.exit(0);');
  put(dir + 'SPEC.md', '| [M1](model) | S1 | rule | `example` |');
  put(dir + 'cases.json', '{"attempts":["first"],"checks":["second"]}');
  const commands = [...Array(18).fill('true'), releaseTestCommand,
    'node tools/npm-drift-check.mjs', 'npm run test:version-truth'];
  put('.github/workflows/ci.yml', commands.map(c => '      - run: ' + c).join('\n'));
  put(dir + 'attempts.test.mjs', "import { test } from './scenario.mjs'; test('first', () => { globalThis.flag = true; });");
  const prefix = "import './attempts.test.mjs'; import { test } from './scenario.mjs'; import assert from 'node:assert/strict'; test('S1 example', () => {});";
  const run = (args, status, message, override = {}) => {
    const r = spawnSync(process.execPath, [runner, ...args], {
      cwd: root, encoding: 'utf8', timeout: 30_000,
      env: { HOME: temp, TMPDIR: temp, PATH: env.PATH, ...override },
    });
    assert.ifError(r.error);
    assert.equal(r.status, status, r.stdout + r.stderr);
    assert.match(r.stdout + r.stderr, message);
    return r.stdout + r.stderr;
  };
  for (const visible of [true, false]) {
    put(controls, prefix + " test('second', () => assert.equal(Boolean(globalThis.flag), " + visible + "));");
    git('add', '--', '.github', 'tools', 'package.json', 'package-lock.json');
    if (visible) {
      const other = join(temp, 'another-repository');
      run(['--overlap'], 1, /Ambiguous Git environment/, { GIT_DIR: other });
      run(['--overlap'], 1, /Ambiguous Git environment/, { GIT_WORK_TREE: other });
      run(['--overlap'], 1, /Ambiguous Git environment/, { GIT_INDEX_FILE: other });
    }
    const serial = run([], visible ? 0 : 1, visible ? /21\/21 steps green/ : /20\/21 steps green/);
    const parallel = run(['--overlap'], visible ? 0 : 1, visible ? /3 release tests passed/ : /No verified release test result/);
    for (const summary of [serial, parallel]) {
      if (visible) assert.doesNotMatch(summary, /reported test positions/);
      else assert.match(summary, /reported test positions 3\b/);
    }
  }
  put(controls, prefix);
  git('add', '--', controls);
  assert.match(run(['--overlap'], 1, /No verified release test result/), /test position unavailable/);

  // Exercise the real copies in both directions. A serial reader must see
  // a previous write even if Git ignores that path.
  put('.gitignore', 'node_modules/\n');
  const marker = 'node_modules/left-behind';
  const write = "mkdirSync('node_modules', { recursive: true }); writeFileSync('" + marker + "', 'x');";
  const imports = "import { existsSync, mkdirSync, writeFileSync } from 'node:fs';";
  const absent = "assert.ok(!existsSync('" + marker + "'));";
  commands[0] = 'node tools/prepare.mjs';
  put('.github/workflows/ci.yml', commands.map(c => '      - run: ' + c).join('\n'));
  for (const inSuite of [false, true]) {
    put('tools/prepare.mjs', imports + (inSuite ? '' : write));
    put(controls, prefix + imports + "test('second', () => { " + (inSuite ? write : absent) + " });");
    put('tools/npm-drift-check.mjs', inSuite ? imports + "if (existsSync('" + marker + "')) process.exit(1);" : '');
    git('add', '--', '.github', '.gitignore', 'tools');
    run([], 1, /20\/21 steps green/);
    rmSync(join(root, marker));
    run(['--overlap'], 1, /prepared working copies differ/);
  }
});

test('prepared copies reveal changes to ignored inputs', t => {
  const root = mkdtempSync(join(tmpdir(), 'ci-install-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dep = join(root, 'node_modules'), file = join(dep, 'index.js');
  const candidate = { entries: Buffer.alloc(0) };
  mkdirSync(dep);
  writeFileSync(file, 'true');
  const installed = installedInputs(root, candidate);
  const check = () => installedInputs(root, candidate, installed);
  assert.doesNotThrow(check);
  writeFileSync(file, 'null');
  assert.throws(check, /working copies differ/);
  writeFileSync(file, 'true');
  assert.doesNotThrow(check);
  rmSync(file);
  assert.throws(check, /working copies differ/);
  symlinkSync('..', file);
  assert.throws(check, /working copies differ/);
  rmSync(file);
  writeFileSync(file, 'true');
  mkdirSync(join(dep, 'extra'));
  assert.throws(check, /working copies differ/);
});

test('the battery requires a complete result from each child and credits only exact names', () => {
  const root = mkdtempSync(join(tmpdir(), 'ust-observations-'));
  const put = (path, text) => writeFileSync(join(root, path), text);
  try {
    for (const dir of ['tools/release-checks', 'packages/ust-protocol', 'vectors'])
      mkdirSync(join(root, dir), { recursive: true });
    put('tools/vacuity-battery.mjs', read('../vacuity-battery.mjs'));
    put('tools/release-checks/policy.mjs', read('policy.mjs'));
    put('tools/mutations.mjs', `
      export const MUTATIONS = Array.from({ length: 10 }, (_, id) => ({
        id, file: 'subject', mustDetect: true,
        observe: id ? ['conformance'] : ['conformance', 'byte-vectors'],
      }));
      export const applyMutation = ({ id }) => String(id);
    `);
    put('subject', 'original');
    const checks = ['one-long', 'two', 'three', 'four', 'five', 'one', 'diagnostic',
      ...Array.from({ length: 493 }, (_, i) => 'other-' + i)];
    const records = checks.slice(0, 60).map(id => ({ id, conformance_check: id }));
    put('tools/lockstep-registry.json', JSON.stringify({ records }));
    put('vectors/conformance-checks.json', JSON.stringify({ checks }));
    put('vectors/checker-byte-vectors.json', '{}');
    put('packages/ust-protocol/conformance.mjs', `
      import { readFileSync } from 'node:fs';
      if (!process.argv.includes('--vacuity-report')) throw Error('missing report request');
      console.log('    ✗ diagnostic');
      const names = ['one-long', 'two', 'three', 'four', 'five', 'conditional'];
      const report = { channel: 'conformance', pass: 495, fail: 6, executed: 501, names };
      const mode = readFileSync('mode', 'utf8');
      const id = mode === 'valid' ? 'valid' : readFileSync('subject', 'utf8');
      if (id === '3') names.pop();
      if (id !== '0') process.send(report);
      if (id === '1') process.send(report);
      process.exitCode = id === '2' ? 0 : 1;
    `);
    put('packages/ust-protocol/run-byte-vectors.mjs', `
      process.send({ channel: 'byte-vectors', pass: 1, fail: 31, observed: 31 });
      process.exitCode = 1;
    `);
    const run = mode => {
      put('mode', mode);
      const result = spawnSync(process.execPath, ['tools/vacuity-battery.mjs'], { cwd: root, encoding: 'utf8' });
      assert.equal(readFileSync(join(root, 'subject'), 'utf8'), 'original');
      return result;
    };
    const green = run('valid');
    assert.equal(green.status, 0, green.stderr);
    assert.match(green.stdout, /battery: 5\/60 registered checks PROVEN/);
    assert.match(green.stdout, /non-vacuity: 5\/500 conformance checks/);
    assert.match(green.stdout, /, 31 failed byte-suite assertion/);
    assert.match(green.stdout, /1 additional failure name/);
    const red = run('invalid');
    assert.equal(red.status, 1);
    // A second channel detected the first break. A missing result must still fail.
    for (const id of [0, 1, 2, 3]) assert.ok(red.stderr.includes('[' + id + '] incomplete conformance evidence'));
    assert.doesNotMatch(red.stdout, /PROVEN non-vacuous/);
    records.at(-1).conformance_check = 'conditional';
    put('tools/lockstep-registry.json', JSON.stringify({ records }));
    const absent = run('valid');
    assert.equal(absent.status, 1);
    assert.match(absent.stderr, /registered check is missing from the original suite manifest/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

runDirect(import.meta.url, () => inventory(fileURLToPath(new URL('../../', import.meta.url))));
