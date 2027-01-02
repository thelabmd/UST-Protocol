// SPDX-License-Identifier: Apache-2.0
// The command, package order and step names come from the release workflow.
// The registry and Actions history survive a restart. The runner filesystem
// does not. No test can fall through to the system npm, git or GitHub.
import { runDirect, test } from './scenario.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  chmodSync, copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { priorEvidence } from './attempts.mjs';

const read = (file) => readFileSync(new URL(file, import.meta.url), 'utf8');
const workflow = read('../../.github/workflows/release.yml');
const prefix = 'node tools/publish-line.mjs --job "$RUNNER_TEMP" "$UST_RELEASE_RUN"';
const output = ' >> "$GITHUB_OUTPUT"';
const commands = workflow.split(/^      - name: /m).slice(1).flatMap(block => {
  const name = block.split('\n')[0];
  const cmd = /^        run: (.+)$/m.exec(block)?.[1];
  if (!cmd?.startsWith(prefix)) return [];
  const args = cmd.slice(prefix.length).replace(output, '').trim().split(' ').filter(Boolean);
  const condition = /        if: ([\s\S]*?)\n        run: /.exec(block)[1]
    .replace(/^>-\s+/, '').replace(/\s+/g, ' ');
  const id = /^        id: (\w+)$/m.exec(block)?.[1];
  return [{ name, args, condition, id, outputs: cmd.endsWith(output) }];
});
const dirs = [...read('../publish-line.mjs').matchAll(/'(packages\/[a-z0-9-]+)'/g)].map((m) => m[1]);

test('the release workflow retains observations and separates every last read from its only possible send', () => {
  assert.deepEqual([...dirs].sort(), JSON.parse(read('../../package.json')).workspaces.slice().sort());
  const live = "inputs.mode == 'publish' && !inputs.dry-run";
  const step = (name, args, condition = live, id, outputs = false) => ({ name, args, condition, id, outputs });
  assert.deepEqual(commands, [
    step('Check earlier submission steps', ['--history'], live, 'history'),
    step('Inspect the release line', []),
    step('Record release observations', ['--evidence'],
      "always() && !cancelled() && steps.history.outcome == 'success'", 'evidence', true),
    ...dirs.map((dir, i) => step('Unseen ' + dir, ['--unseen', dir],
      "always() && !cancelled() && steps.evidence.outcome == 'success' && steps.evidence.outputs.p" + i + " == 'yes'")),
    ...dirs.flatMap((dir, i) => [
      step('Read ' + dir, ['--read', dir], live, 'read' + i, true),
      step('Submit ' + dir, ['--submit', dir], live + " && steps.read" + i + ".outputs.send == 'yes'"),
    ]),
    step('Confirm every workspace version on latest', ['--verify']),
    step('Confirm failed read', ['--failed-read'], 'failure() && !cancelled() && (' +
      dirs.map((_, i) => 'steps.read' + i + ".outputs.suspended == 'yes'").join(' || ') + ')'),
  ]);
  assert.match(workflow, /--history\n +\- name: the full local mirror.*\n +run: node tools\/run-ci-locally\.mjs \$\{\{ !inputs\.dry-run && '--release' \|\| '--dry-run' \}\} "\$RUNNER_TEMP"/);
  assert.equal(workflow.match(/run: node tools\/publish-line\.mjs/g).length, commands.length + 1);
  assert.match(workflow, /if: inputs.mode == 'publish' && inputs.dry-run\n +run: node tools\/publish-line.mjs --dry-run/);
  assert.match(workflow, /concurrency:\n  group: release\n  cancel-in-progress: false/);
  assert.match(workflow, /UST_RELEASE_RUN: \$\{\{ github\.run_id \}\}\/\$\{\{ github\.run_number \}\}\/\$\{\{ github\.run_attempt \}\}\/\$\{\{ github\.sha \}\}/);
  assert.doesNotMatch(workflow, /run:.*\$\{\{ inputs\.resume-reason \}\}/);
});

const api = '/repos/thelabmd/UST-Protocol/actions/';
const listing = api + 'workflows/release.yml/runs?per_page=100&page=1';
const jobList = (id) => api + 'runs/' + id + '/jobs?filter=all&per_page=100&page=1';
const runRecord = (number) => ({
  workflow_id: 328395778, path: '.github/workflows/release.yml',
  repository: { full_name: 'thelabmd/UST-Protocol' }, event: 'workflow_dispatch',
  id: 52802137765 + number - 21, run_number: number, run_attempt: 1,
  head_sha: number.toString(16).padStart(40, '0'), status: 'completed',
});

export function publisherFixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'publish-check-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'bin'), base = join(root, 'source');
  mkdirSync(bin);
  symlinkSync(process.execPath, join(bin, 'node'));
  for (const cmd of ['tar', 'gzip']) symlinkSync('/usr/bin/' + cmd, join(bin, cmd));
  writeFileSync(join(bin, 'sleep'), '#!/bin/sh\nprintf "%s\\n" "$1" >> "$PATH/delays"\n', { mode: 0o700 });
  copyFileSync(new URL('npm-stub.cjs', import.meta.url), join(bin, 'npm'));
  chmodSync(join(bin, 'npm'), 0o700);
  writeFileSync(join(bin, 'git'), `#!/usr/bin/env node
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const files = JSON.parse(readFileSync(join(__dirname, 'manifests.json')));
const [cmd, path] = process.argv.slice(2);
if (cmd === 'rev-parse' && path === 'HEAD') process.stdout.write(files.current);
else if (cmd === 'show' && files[path]) process.stdout.write(JSON.stringify(files[path]));
else process.exit(1);
`, { mode: 0o700 });
  writeFileSync(join(bin, 'offline.mjs'), `
import { appendFileSync, readFileSync } from 'node:fs';
globalThis.fetch = async (url, opts) => {
  if (opts.redirect !== 'error' || !url.startsWith('https://api.github.com/repos/thelabmd/UST-Protocol/actions/'))
    throw new Error('Unrecognised history request');
  appendFileSync(new URL('reads', import.meta.url), 'GET\\n');
  const pages = JSON.parse(readFileSync(new URL('pages.json', import.meta.url)));
  const page = pages[url.slice('https://api.github.com'.length)];
  return { ok: Boolean(page), json: async () => page };
};
`);
  mkdirSync(join(base, 'tools/release-checks'), { recursive: true });
  for (const file of ['publish-line.mjs', 'release-checks/policy.mjs', 'release-checks/registry.mjs', 'release-checks/attempts.mjs',
    'release-checks/observations.mjs', 'run-ci-locally.mjs', 'npm-drift-check.mjs', 'version-truth-gate.mjs']) {
    copyFileSync(new URL('../' + file, import.meta.url), join(base, 'tools', file));
  }
  const line = {}, manifests = {}, previous = [], jobs = {};
  for (const dir of dirs) {
    const { name, version } = JSON.parse(read('../../' + dir + '/package.json'));
    line[name] = { version, exists: true, current: true, archive: 'file-' + dirs.indexOf(dir) + '.tgz' };
    const cwd = join(base, dir);
    mkdirSync(join(cwd, 'package'), { recursive: true });
    for (const path of [cwd, join(cwd, 'package')]) writeFileSync(join(path, 'package.json'), JSON.stringify({ name, version }));
    writeFileSync(join(cwd, 'package/index.mjs'), 'export const ok = true;');
    execFileSync('tar', ['-czf', 'fixture.tgz', 'package'], { cwd });
    copyFileSync(join(cwd, 'package/index.mjs'), join(cwd, 'index.mjs'));
    copyFileSync(join(cwd, 'fixture.tgz'), join(bin, line[name].archive));
    writeFileSync(join(cwd, 'package/package.json'), JSON.stringify({ name, version: '0.0.1' }));
    execFileSync('tar', ['-czf', join(bin, 'earlier-' + line[name].archive), 'package'], { cwd });
    writeFileSync(join(cwd, 'package/package.json'), JSON.stringify({ name, version: '99.0.0' }));
    execFileSync('tar', ['-czf', join(bin, 'newer-' + line[name].archive), 'package'], { cwd });
  }

  // Include the actual mirror and both registry gates. The remaining no-ops
  // meet the mirror's minimum size without running unrelated CI in a fixture.
  mkdirSync(join(base, '.github/workflows'), { recursive: true });
  const gates = ['node tools/npm-drift-check.mjs', 'npm run test:version-truth'];
  writeFileSync(join(base, '.github/workflows/ci.yml'),
    [...Array(18).fill('true'), ...gates].map(cmd => '      - run: ' + cmd).join('\n') + '\n');
  writeFileSync(join(base, 'package.json'), JSON.stringify({ workspaces: dirs }));
  const repo = 'thelabmd/UST-Protocol';
  const issueURL = 'https://github.com/' + repo + '/issues/189';
  const inventory = Object.keys(line).map(n => n + '@' + line[n].version);
  const selected = inventory.filter((_, i) => ![4, 5, 6].includes(i));
  const quoted = ids => ids.map(x => '`' + x + '`').join(' · ');
  function decision(cwd, options) {
    const status = options.delivery ?? 'pending';
    const verified = status === 'verified';
    const tag = line['ust-protocol'].version.split('-')[1];
    const targets = options.targets ?? selected;
    const link = verified ? issueURL + '#issuecomment-99' : issueURL;
    writeFileSync(join(cwd, 'CHANGELOG.md'), [
      '## ' + tag + ' line' + (verified ? '' : ' — unpublished'), '',
      '**Delivery** ' + status + ' · [#189](' + link + ')', '- **Targets** ' + quoted(targets),
      ...(status === 'deferred' ? ['- **Impact** Waiting', '- **Reason** Held', '- **Review** after review completes'] : []),
      '', '| **' + tag + '** | 285 | ' + quoted(inventory) + ' |',
      ...Array.from({ length: 20 }, (_, i) => '| **fixture** | ' + (201 - i) + ' | Body |'),
      '## rc.38 line', '| **rc.38** | 67 | Older |', '## rc.37 line', '| **rc.37** | 67 | Oldest |',
    ].join('\n'));
    const tracker = { repo, issues: { 189: { state: 'OPEN' } } };
    if (verified) tracker.delivery = { issue: '189', comment: '99',
      provenance: targets.slice().sort(), install: inventory.slice().sort() };
    writeFileSync(join(cwd, 'tools/tracker-state.json'), JSON.stringify(tracker));
  }

  function execute(args, options = {}) {
    const live = args === null;
    const run = runRecord(22 + previous.length);
    const cwd = mkdtempSync(join(root, 'runner-'));
    cpSync(base, cwd, { recursive: true });
    decision(cwd, options);
    manifests.current = run.head_sha;
    if (options.changed) writeFileSync(join(cwd, dirs[0], 'index.mjs'), 'export const ok = false;');
    for (const dir of dirs) {
      manifests[run.head_sha + ':' + dir + '/package.json'] = JSON.parse(readFileSync(join(cwd, dir, 'package.json')));
    }
    const records = [runRecord(21), ...previous, { ...run, status: 'in_progress' }];
    const pages = { [listing]: { total_count: records.length, workflow_runs: records }, ...jobs };
    options.alter?.(pages, manifests);
    for (const [file, value] of Object.entries({ line, manifests, pages }))
      writeFileSync(join(bin, file + '.json'), JSON.stringify(value));
    for (const file of ['calls', 'delays', 'reads']) writeFileSync(join(bin, file), '');
    const identity = [run.id, run.run_number, options.attempt ?? 1, run.head_sha].join('/');
    const steps = [];
    let status = 0, out = '';
    const recipe = options.dryRun ? [{ name: 'Check local archives', args: ['--dry-run'] }, ...commands]
      : live ? options.commands ?? commands : [{ name: 'local', args }];
    const receipt = new Set(), requested = new Set();
    let history = false, evidence = false, suspended = false, gateCalls = [], mirrorStatus;
    function invoke(argv, mirror = false) {
      const env = { HOME: cwd, TMPDIR: cwd, PATH: bin, RUNNER_TEMP: cwd };
      const r = spawnSync(process.execPath, ['--import', join(bin, 'offline.mjs'), ...argv], {
        cwd, encoding: 'utf8', timeout: 90_000, env,
      });
      assert.ifError(r.error);
      assert.equal(r.signal, null);
      out += r.stdout + r.stderr;
      if (r.status !== 0 && !status) status = r.status;
      if (mirror) {
        mirrorStatus = r.status;
        gateCalls = readFileSync(join(bin, 'calls'), 'utf8').split('\n').filter(Boolean);
      }
      return r;
    }
    for (const step of recipe) {
      const [mode, dir] = step.args;
      let enabled = status === 0;
      if (mode === '--evidence') enabled = history;
      if (mode === '--unseen') enabled = evidence && receipt.has(dir);
      if (mode === '--submit') enabled &&= requested.has(dir);
      if (mode === '--failed-read') enabled = status !== 0 && suspended;
      if (options.dryRun) enabled = step === recipe[0];
      if (options.commands) enabled = status === 0; // Direct calls bypass workflow conditions.
      if (!live) enabled = true;
      if (!enabled) {
        steps.push({ name: step.name, status: 'completed', conclusion: 'skipped', started_at: '2026-12-30T00:00:00Z' });
        continue;
      }
      if (options.before) {
        const data = JSON.parse(readFileSync(join(bin, 'line.json')));
        options.before(step.name, data, cwd);
        writeFileSync(join(bin, 'line.json'), JSON.stringify(data));
      }
      const job = live && !options.dryRun ? ['--job', cwd, identity] : [];
      const r = invoke(['tools/publish-line.mjs', ...job, ...step.args]);
      steps.push({ name: step.name, status: 'completed', conclusion: r.status === 0 ? 'success' : 'failure' });
      if (live && mode === '--history' && r.status === 0) {
        history = true;
        invoke(['tools/run-ci-locally.mjs', '--release', cwd, '--resume'], true);
      }
      if (mode === '--evidence' && r.status === 0) {
        evidence = true;
        for (const [, i] of r.stdout.matchAll(/^p(\d+)=yes$/gm)) receipt.add(dirs[Number(i)]);
      }
      if (mode === '--read') {
        if (/^send=yes$/m.test(r.stdout)) requested.add(dir);
        if (/^suspended=yes$/m.test(r.stdout)) suspended = true;
      }
    }
    Object.assign(line, JSON.parse(readFileSync(join(bin, 'line.json'), 'utf8')));
    if (live) {
      previous.push(run);
      jobs[jobList(run.id)] = { total_count: 1, jobs: [{
        name: 'release', status: 'completed', run_id: run.id, run_attempt: 1, head_sha: run.head_sha, steps,
      }] };
    }
    rmSync(cwd, { recursive: true, force: true });
    const trace = (file) => readFileSync(join(bin, file), 'utf8').split('\n').filter(Boolean);
    const calls = trace('calls');
    assert.ok(!calls.some((s) => s.startsWith('unexpected ')), calls.join('\n'));
    const writes = calls.filter(s => s.startsWith('publish-'));
    assert.equal(writes.length, calls.filter(s => s.startsWith('invoked ')).length);
    return { status, out, calls, steps, gateCalls, mirrorStatus, afterGates: calls.slice(gateCalls.length), writes,
      delays: trace('delays').map(Number), historyReads: trace('reads').length };
  }
  return { line, run: (...args) => execute(args.length ? args : null), dispatch: (opts) => execute(null, opts),
    local: (...args) => execute(args) };
}

const pending = (row, options = {}) => Object.assign(row, { exists: false, current: false }, options);
const writesFor = (...names) => names.map((name) => 'publish-latest ' + name);

test('the seven measured delays fit the read budget, preserving exactly seven ordered submissions', (t) => {
  const { line, run } = publisherFixture(t);
  const names = ['ust-protocol', '@ust-protocol/mcp', '@ust-protocol/web-signer', 'ust-light', 'diarium',
    '@ust-protocol/operator', '@ust-protocol/cli'];
  // Each number is the delay after this package's acknowledgement. The
  // simulated clock in the stub measures elapsed time across the entire job.
  let start = 0;
  for (const [i, seconds] of [126, 95, 75, 126, 95, 75, 96].entries()) {
    pending(line[names[i]], { after: start + seconds });
    start += [150, 120, 90, 150, 120, 90, 120][i];
  }
  const r = run();
  assert.equal(r.status, 0, r.out);
  assert.deepEqual(r.writes, writesFor(...names));
  assert.equal(r.delays.reduce((s, n) => s + n, 0), 840);
  assert.match(r.out, /10\/10 workspace versions confirmed/);
});

test('two E404 responses cannot authorize a second submission of an entirely absent package', (t) => {
  const { line, run } = publisherFixture(t);
  pending(line['ust-protocol'], { after: 181, noCatalogue: true });
  pending(line.diarium);
  const first = run();
  assert.equal(first.status, 1, first.out);
  assert.deepEqual(first.writes, writesFor('ust-protocol'));
  const uncertain = run();
  assert.equal(uncertain.status, 1, uncertain.out);
  assert.deepEqual(uncertain.writes, []);
  assert.ok(uncertain.afterGates.every((s) => s.startsWith('view ')));
  line['ust-protocol'].after = 0;
  const seen = run();
  assert.equal(seen.status, 0, seen.out);
  assert.deepEqual(seen.writes, writesFor('diarium'));
});

test('a later local archive failure leaves every submission unstarted and the next dispatch eligible', (t) => {
  const { line, run } = publisherFixture(t);
  pending(line['ust-protocol']);
  pending(line.diarium, { brokenPack: true });
  const bad = run();
  assert.equal(bad.status, 1, bad.out);
  assert.deepEqual(bad.writes, []);
  line.diarium.brokenPack = false;
  const done = run();
  assert.equal(done.status, 0, done.out);
  assert.deepEqual(done.writes, writesFor('ust-protocol', 'diarium'));
});

test('restart before visibility protects the attempted version across revisions and skipped jobs', (t) => {
  const { line, run } = publisherFixture(t);
  pending(line['ust-protocol'], { after: 181 });
  pending(line.diarium);
  const stop = run();
  assert.equal(stop.status, 1, stop.out);
  assert.match(stop.out, /acknowledged/);
  assert.match(stop.out, /unconfirmed attempt/);
  assert.deepEqual(stop.writes, writesFor('ust-protocol'));
  assert.deepEqual(stop.delays, [2, 4, 8, 16, 30, 30, 30, 30, 30]);
  for (let i = 0; i < 2; i++) {
    const restart = run();
    assert.equal(restart.status, 1, restart.out);
    assert.deepEqual(restart.writes, []);
    assert.deepEqual(restart.delays, stop.delays);
    assert.ok(restart.afterGates.every((s) => s.startsWith('view ')));
  }
  // The runner that started with a 404 sees the version while waiting.
  line['ust-protocol'].after = 10;
  const done = run();
  assert.equal(done.status, 0, done.out);
  assert.deepEqual(done.delays, [2, 4, 8]);
  assert.deepEqual(done.writes, writesFor('diarium'));
  const finished = run();
  assert.equal(finished.status, 0, finished.out);
  assert.deepEqual(finished.writes, []);
});

test('a lost response never gives the next process authority to repeat the write', (t) => {
  const { line, run } = publisherFixture(t);
  pending(line['ust-protocol'], { after: 300, lostReply: true });
  pending(line.diarium);
  const stopped = run();
  assert.equal(stopped.status, 1);
  assert.match(stopped.out, /outcome uncertain/);
  assert.deepEqual(stopped.writes, writesFor('ust-protocol'));
  assert.deepEqual(stopped.delays, []);
  const again = run();
  assert.equal(again.status, 1);
  assert.deepEqual(again.writes, []);
  assert.match(again.out, /unconfirmed attempt/);
  line['ust-protocol'].after = 0;
  const done = run();
  assert.equal(done.status, 0, done.out);
  assert.deepEqual(done.writes, writesFor('diarium'));
});

test('failed or contradictory reads after acceptance stop immediately, even during propagation', (t) => {
  for (const fault of ['readError', 'disagree']) {
    const { line, run } = publisherFixture(t);
    pending(line['ust-protocol'], { [fault]: true });
    pending(line.diarium);
    const r = run();
    assert.equal(r.status, 1, r.out);
    assert.deepEqual(r.writes, writesFor('ust-protocol'));
    assert.deepEqual(r.delays, []);
    assert.match(r.out, /reject/);
  }
});

test('a newer tag or an unrelated unreadable package stops all writes, even with an unresolved attempt', (t) => {
  const { line, run } = publisherFixture(t);
  pending(line['ust-protocol'], { after: 900 });
  pending(line.diarium);
  assert.deepEqual(run().writes, writesFor('ust-protocol'));
  for (const fault of ['newer', 'unknown']) {
    line.diarium[fault] = true;
    const r = run();
    assert.equal(r.status, 1, r.out);
    assert.deepEqual(r.delays, []);
    assert.deepEqual(r.writes, []);
    line.diarium[fault] = false;
  }
});

test('a skipped dry run with timestamps protects nothing, and a different old version is separate', (t) => {
  const { line, run, dispatch } = publisherFixture(t);
  pending(line['ust-protocol'], { after: 900 });
  assert.equal(run().status, 1);
  // Replace only the previous manifest. The registry now describes a new
  // package version which has never been submitted.
  Object.assign(line['ust-protocol'], { accepted: false, after: 0 });
  const result = dispatch({
    alter(pages, manifests) {
      manifests[runRecord(22).head_sha + ':packages/ust-protocol/package.json'].version = '0.0.2';
    },
  });
  assert.equal(result.status, 0, result.out);
  assert.deepEqual(result.writes, writesFor('ust-protocol'));
  const other = publisherFixture(t);
  pending(other.line.diarium);
  const frozen = other.dispatch({ dryRun: true });
  assert.equal(frozen.status, 0);
  assert.equal(frozen.historyReads, 0);
  assert.deepEqual(frozen.writes, []);
  const after = other.run();
  assert.equal(after.status, 0, after.out);
  assert.deepEqual(after.writes, writesFor('diarium'));
});

test('missing history and job identity errors stop before consulting npm', (t) => {
  const mutations = [
    (pages) => { delete pages[listing]; },
    (pages) => { pages[listing].total_count++; },
    (pages) => { pages[listing].workflow_runs[0].id++; },
    (pages) => { pages[listing].workflow_runs[1].head_sha = 'f'.repeat(40); },
    (pages) => { pages[listing].workflow_runs[1].workflow_id++; },
    (pages) => { pages[listing].workflow_runs[1].run_number++; },
    (pages) => { pages[listing].workflow_runs[1].event = 'push'; },
    (pages) => { pages[listing].workflow_runs[1].status = 'completed'; },
    (_pages, manifests) => { manifests.current = 'e'.repeat(40); },
  ];
  for (const alter of mutations) {
    const f = publisherFixture(t);
    const r = f.dispatch({ alter });
    assert.equal(r.status, 1);
    assert.deepEqual(r.calls, []);
  }
  const retry = publisherFixture(t).dispatch({ attempt: 2 });
  assert.equal(retry.status, 1);
  assert.equal(retry.historyReads, 0);
  assert.deepEqual(retry.calls, []);
});

test('an incomplete list of prior runs, attempts, steps or manifests cannot admit a restart', (t) => {
  const f = publisherFixture(t);
  pending(f.line['ust-protocol'], { after: 181 });
  assert.equal(f.run().status, 1);
  const prior = runRecord(22);
  const key = jobList(prior.id);
  const edits = [
    (p) => { p[listing].workflow_runs.splice(1, 1); p[listing].total_count--; },
    (p) => { p[listing].workflow_runs[1].run_attempt = 2; },
    (p) => { p[listing].workflow_runs[1].status = 'in_progress'; },
    (p) => { delete p[key]; },
    (p) => { p[key].total_count++; },
    (p) => { p[key].jobs[0].run_id++; },
    (p) => { p[key].jobs[0].steps.splice(2, 1); },
    (p) => { p[key].jobs[0].steps[2].status = 'in_progress'; },
    (p) => { p[key].jobs[0].steps[2].name = 'Submit packages/other'; },
    (_p, files) => { delete files[prior.head_sha + ':packages/ust-protocol/package.json']; },
  ];
  for (const change of edits) {
    const r = f.dispatch({
      alter(pages, files) {
        const input = structuredClone(pages);
        change(input, files);
        for (const k of Object.keys(pages)) delete pages[k];
        Object.assign(pages, input);
      },
    });
    assert.equal(r.status, 1, r.out);
    assert.deepEqual(r.calls, []);
  }
});

test('a caller cannot skip the plan, reorder a step, reuse one or turn a dry run into a live invocation', (t) => {
  const cmd = name => commands.find(c => c.name === name);
  const read = cmd('Read ' + dirs[0]), send = cmd('Submit ' + dirs[0]);
  const start = commands.slice(0, 3);
  const admitted = [...start, cmd('Unseen ' + dirs[0])];
  for (const parts of [[send], [...start, read], [...admitted, cmd('Read ' + dirs[1])],
    [...admitted, send], [...admitted, read, read], [...admitted, cmd('Confirm every workspace version on latest')]]) {
    const f = publisherFixture(t);
    pending(f.line['ust-protocol']);
    const r = f.dispatch({ commands: parts });
    assert.equal(r.status, 1, r.out);
    assert.deepEqual(r.writes, []);
  }
  const f = publisherFixture(t);
  for (const args of [[], ['--verify'], ['--history'], ['--submit', dirs[0]], ['--evidence'],
    ['--read', dirs[0]], ['--unseen', dirs[0]], ['--failed-read'],
    ['--job', '.', '22/23/1/invalid', '--dry-run'], ['--dry-run', '--history']]) {
    const r = f.local(...args);
    assert.equal(r.status, 1);
    assert.equal(r.historyReads, 0);
    assert.deepEqual(r.calls, []);
  }
  const dry = f.local('--dry-run');
  assert.equal(dry.status, 0);
  assert.equal(dry.historyReads, 0);
  assert.deepEqual(dry.writes, []);
});

test('a version becoming visible after preflight must still match the checkout before the next write', (t) => {
  const { line, run, dispatch } = publisherFixture(t);
  pending(line['ust-protocol'], { after: 181 });
  pending(line.diarium);
  assert.deepEqual(run().writes, writesFor('ust-protocol'));
  line['ust-protocol'].after = 2;
  const r = dispatch({ changed: true });
  assert.equal(r.status, 1, r.out);
  assert.deepEqual(r.writes, []);
  assert.match(r.out, /published archive differs|PUBLISHED artifact/);
});

// Compare the decision that actually passed S6 with the one offered to S18.
test('a later edit cannot turn a deferred delivery into a pending release', t => {
  const { line, dispatch } = publisherFixture(t);
  pending(line.diarium);
  const result = dispatch({
    delivery: 'deferred',
    before(name, _data, cwd) {
      if (name !== 'Inspect the release line') return;
      const file = join(cwd, 'CHANGELOG.md');
      writeFileSync(file, readFileSync(file, 'utf8').replace('**Delivery** deferred', '**Delivery** pending'));
    },
  });
  assert.equal(result.mirrorStatus, 0, result.out);
  assert.deepEqual(result.writes, []);
  assert.equal(result.status, 1);
});

// The two runners see identical final registry answers. The test in #189
// (comment 8232834605) counted the refused duplicate even though npm failed.
const stepResult = (r, name) => r.steps.find(s => s.name === name).conclusion;
const disappear = row => pending(row, { accepted: true });
const beforePlan = change => (name, data, cwd) => {
  if (name === 'Inspect the release line') change(data, cwd);
};

for (const seen of [false, true]) {
  test('previously checked Light before a lost core reply ' + seen, t => {
    const { line, run } = publisherFixture(t);
    pending(line['ust-protocol'], { lostReply: true, after: 500 });
    Object.assign(line['ust-light'], { exists: seen, current: seen, accepted: seen });
    const first = run();
    assert.equal(first.status, 1, first.out);
    assert.deepEqual(first.writes, writesFor('ust-protocol'));
    assert.equal(first.afterGates.includes('archive ust-light'), seen);
    assert.equal(stepResult(first, 'Unseen packages/ust-light'), seen ? 'skipped' : 'success');
    assert.equal(stepResult(first, 'Submit packages/ust-light'), 'skipped');

    line['ust-protocol'].after = 0;
    pending(line['ust-light']);
    const retry = run();
    assert.equal(retry.mirrorStatus, 0, retry.out);
    assert.deepEqual(retry.writes, seen ? [] : writesFor('ust-light'));
    assert.equal(retry.status, seen ? 1 : 0, retry.out);
    if (seen) assert.match(retry.out, /no fresh permission/);
  });
}

test('OTS outside the seven targets cannot be sent before or after either delivery decision', t => {
  const ots = '@ust-protocol/ots-verify';
  const early = publisherFixture(t);
  disappear(early.line[ots]);
  const refused = early.run();
  assert.equal(refused.mirrorStatus, 1);
  assert.match(refused.out, /untracked-version/);
  assert.deepEqual(refused.writes, []);
  for (const delivery of ['pending', 'verified']) {
    const { line, dispatch } = publisherFixture(t);
    if (delivery === 'pending') pending(line.diarium);
    const later = dispatch({ delivery, before: beforePlan(data => disappear(data[ots])) });
    assert.equal(later.mirrorStatus, 0, later.out);
    assert.equal(later.status, 1);
    assert.ok(later.afterGates.includes('view ' + ots));
    assert.deepEqual(later.writes, []);
  }
});

for (const gate of ['delivery', 'comparison', 'both']) {
  test('visibility at ' + gate + ' still excludes a target absent during planning', t => {
    const { line, dispatch } = publisherFixture(t);
    pending(line.diarium);
    const light = line['ust-light'];
    if (gate === 'comparison') pending(light);
    if (gate !== 'both') light.comparison = { exists: gate === 'comparison', current: gate === 'comparison' };
    const r = dispatch({ before: beforePlan(data => disappear(data['ust-light'])) });
    assert.equal(r.mirrorStatus, 0, r.out);
    assert.equal(r.gateCalls.filter(op => op === 'archive ust-light').length, gate === 'both' ? 2 : 1);
    assert.equal(r.status, 1);
    assert.deepEqual(r.writes, []);
    assert.equal(stepResult(r, 'Unseen packages/ust-light'), 'skipped');
  });
}

test('admission must survive until the send and a complete mirror must supply it', t => {
  for (const point of ['before planning', 'before sending']) {
    const { line, dispatch } = publisherFixture(t);
    pending(line['ust-protocol']);
    const result = dispatch({
      before(name, _data, cwd) {
        if (point === 'before planning' && name === 'Inspect the release line') {
          rmSync(join(cwd, 'ust-publication/admitted'));
        } else if (point === 'before sending' && name === 'Submit packages/ust-protocol') {
          const file = join(cwd, 'CHANGELOG.md');
          writeFileSync(file, readFileSync(file, 'utf8').replace('**Delivery** pending', '**Delivery** deferred'));
        }
      },
    });
    assert.equal(result.mirrorStatus, 0, result.out);
    assert.equal(result.status, 1);
    assert.deepEqual(result.writes, []);
    if (point === 'before sending') assert.equal(stepResult(result, 'Submit packages/ust-protocol'), 'failure');
  }
});

test('a failed last read can recover while a lost reply protects the possible submission', t => {
  for (const lostReply of [false, true]) {
    const { line, dispatch, run } = publisherFixture(t);
    pending(line.diarium, lostReply ? { after: 500, lostReply } : {});
    const first = dispatch({
      before(name, data) {
        if (!lostReply && name === 'Read packages/diarium') data.diarium.unknown = true;
      },
    });
    assert.equal(first.status, 1, first.out);
    assert.deepEqual(first.writes, lostReply ? writesFor('diarium') : []);
    assert.equal(stepResult(first, 'Read packages/diarium'), lostReply ? 'success' : 'failure');
    assert.equal(stepResult(first, 'Submit packages/diarium'), lostReply ? 'failure' : 'skipped');
    assert.equal(stepResult(first, 'Confirm failed read'), lostReply ? 'skipped' : 'success');
    line.diarium.unknown = false;
    const retry = run();
    assert.equal(retry.status, lostReply ? 1 : 0, retry.out);
    assert.deepEqual(retry.writes, lostReply ? [] : writesFor('diarium'));
    assert.equal(retry.delays.reduce((s, n) => s + n, 0), lostReply ? 180 : 0);
  }
});

test('the first positive read survives a failure later in the same preflight', t => {
  const { line, dispatch, run } = publisherFixture(t);
  pending(line.diarium);
  const first = dispatch({ changed: true });
  assert.equal(first.mirrorStatus, 1, first.out);
  assert.ok(first.gateCalls.includes('archive ust-light'));
  assert.equal(stepResult(first, 'Inspect the release line'), 'skipped');
  assert.equal(stepResult(first, 'Unseen packages/ust-light'), 'skipped');
  assert.equal(stepResult(first, 'Unseen packages/diarium'), 'success');
  assert.deepEqual(first.writes, []);
  disappear(line['ust-light']);
  const retry = run();
  assert.equal(retry.mirrorStatus, 0, retry.out);
  assert.equal(retry.status, 1);
  assert.deepEqual(retry.writes, []);
});

test('a positive exact lookup cannot be forgotten when the catalogue then fails', t => {
  const { line, dispatch, run } = publisherFixture(t);
  pending(line['ust-light']);
  const first = dispatch({
    before(name, data) {
      if (name === 'Read packages/ust-light') Object.assign(data['ust-light'],
        { exists: true, current: true, accepted: true, badCatalogue: true });
    },
  });
  assert.equal(first.status, 1);
  assert.equal(stepResult(first, 'Read packages/ust-light'), 'failure');
  assert.equal(stepResult(first, 'Confirm failed read'), 'skipped');
  assert.deepEqual(first.writes, []);
  pending(line['ust-light'], { badCatalogue: false });
  const retry = run();
  assert.equal(retry.status, 1, retry.out);
  assert.deepEqual(retry.writes, []);
});

for (const stage of ['delivery', 'comparison', 'plan', 'read']) {
  test('latest names the omitted target during ' + stage + ' and recedes before the retry', t => {
    const { line, dispatch, run } = publisherFixture(t);
    // Exact lookup gives E404, the version list omits the target, but the
    // maintained tag points to it. Only one observation has this conflict.
    pending(line['ust-light'], {
      current: stage === 'delivery',
      comparison: { current: stage === 'comparison' },
    });
    const first = dispatch({
      before(step, data) {
        if ((stage === 'plan' && step === 'Inspect the release line') ||
            (stage === 'read' && step === 'Read packages/ust-light')) data['ust-light'].current = true;
      },
    });
    assert.equal(first.status, 1, first.out);
    assert.deepEqual(first.writes, []);
    assert.equal(stepResult(first, 'Unseen packages/ust-light'), stage === 'read' ? 'success' : 'skipped');
    assert.equal(stepResult(first, 'Read packages/ust-light'), stage === 'read' ? 'failure' : 'skipped');
    assert.equal(stepResult(first, 'Confirm failed read'), 'skipped');
    pending(line['ust-light'], { comparison: undefined });
    const retry = run();
    assert.equal(retry.status, 1, retry.out);
    assert.deepEqual(retry.writes, []);
  });
}

test('exact absence and an unavailable catalogue before sending preserve a fresh check', t => {
  const { line, dispatch, run } = publisherFixture(t);
  pending(line['ust-light']);
  const first = dispatch({
    before(step, data) {
      if (step === 'Read packages/ust-light') data['ust-light'].badCatalogue = true;
    },
  });
  assert.equal(first.status, 1, first.out);
  assert.deepEqual(first.writes, []);
  assert.equal(stepResult(first, 'Confirm failed read'), 'success');
  assert.equal(stepResult(first, 'Submit packages/ust-light'), 'skipped');
  line['ust-light'].badCatalogue = false;
  const retry = run();
  assert.equal(retry.status, 0, retry.out);
  assert.deepEqual(retry.writes, writesFor('ust-light'));
});

test('new visibility at the last read skips the send and survives another dispatch', t => {
  const { line, dispatch, run } = publisherFixture(t);
  pending(line['ust-light']);
  const result = dispatch({
    before(name, data) {
      if (name === 'Read packages/ust-light') Object.assign(data['ust-light'],
        { exists: true, current: true, accepted: true });
    },
  });
  assert.equal(result.status, 0, result.out);
  assert.equal(stepResult(result, 'Unseen packages/ust-light'), 'success');
  assert.equal(stepResult(result, 'Submit packages/ust-light'), 'skipped');
  assert.ok(result.afterGates.includes('archive ust-light'));
  assert.deepEqual(result.writes, []);
  disappear(line['ust-light']);
  const again = run();
  assert.equal(again.status, 1);
  assert.deepEqual(again.writes, []);
});

test('MCP becomes ready only after the core version and contents are confirmed', t => {
  const { line, run } = publisherFixture(t);
  const core = 'ust-protocol', mcp = '@ust-protocol/mcp';
  pending(line[core], { after: 181 });
  pending(line[mcp]);
  const first = run();
  assert.deepEqual(first.writes, writesFor(core));
  assert.equal(stepResult(first, 'Unseen ' + dirs[1]), 'success');
  assert.equal(stepResult(first, 'Read ' + dirs[1]), 'skipped');
  const waiting = run();
  assert.equal(waiting.status, 1);
  assert.deepEqual(waiting.writes, []);
  line[core].after = 2;
  const next = run();
  assert.equal(next.status, 0, next.out);
  assert.deepEqual(next.writes, writesFor(mcp));
  const checked = next.afterGates.indexOf('archive ' + core);
  assert.ok(checked >= 0 && checked < next.afterGates.indexOf('publish-latest ' + mcp));
});

for (const gate of ['delivery', 'comparison']) {
  test('a newer latest at ' + gate + ' blocks a send even if it recedes before the plan', t => {
    const { line, dispatch } = publisherFixture(t);
    pending(line.diarium, { newer: gate === 'delivery', comparison: { newer: gate === 'comparison' } });
    const result = dispatch({ before: beforePlan(data => { data.diarium.newer = false; }) });
    assert.deepEqual(result.writes, []);
    assert.equal(result.mirrorStatus, 1, result.out);
    assert.match(result.out, /newer than/);
    assert.equal(stepResult(result, 'Unseen packages/diarium'), 'skipped');
    assert.equal(stepResult(result, 'Inspect the release line'), 'skipped');
  });
}

for (const stage of ['Read', 'Submit']) {
  for (const change of ['archive', 'source', 'missing']) {
    test('a changed ' + change + ' stops before npm at ' + stage, t => {
      const { line, dispatch } = publisherFixture(t);
      pending(line['ust-protocol']);
      const result = dispatch({
        before(name, _data, cwd) {
          if (name !== stage + ' packages/ust-protocol') return;
          const source = join(cwd, 'packages/ust-protocol/index.mjs');
          if (change === 'archive') {
            const file = join(cwd, 'ust-publication/candidate-0.tgz');
            chmodSync(file, 0o600);
            writeFileSync(file, 'replaced');
          } else if (change === 'missing') rmSync(source);
          else writeFileSync(source, 'export const ok = false;');
        },
      });
      assert.equal(result.mirrorStatus, 0);
      assert.ok(result.afterGates.includes('pack ust-protocol'));
      assert.equal(stepResult(result, stage + ' packages/ust-protocol'), 'failure');
      assert.equal(result.status, 1);
      assert.deepEqual(result.writes, []);
    });
  }
}

test('the checked archive excludes a file added to the workspace after packing', t => {
  const { line, dispatch } = publisherFixture(t);
  pending(line.diarium);
  const r = dispatch({
    before(name, _data, cwd) {
      if (name === 'Submit packages/diarium') writeFileSync(join(cwd, 'packages/diarium/new.txt'), 'new');
    },
  });
  assert.equal(r.status, 0, r.out);
  assert.deepEqual(r.writes, writesFor('diarium'));
  assert.ok(r.calls.includes('checked-file diarium'));
});

// Vary the whole set of pending versions and the point of interruption.
// The expected remaining work follows from the original set and the cut,
// independently of how the history reader translates step conclusions.
test('every pending subset survives a cut at each position in release order', () => {
  const step = (name, conclusion) => ({ name, status: 'completed', conclusion });
  for (let mask = 0; mask < 2 ** dirs.length; mask++) {
    const due = dirs.filter((_dir, i) => mask & (1 << i));
    for (const [stop, current] of dirs.entries()) {
      for (const cut of ['before', 'failed read', 'lost reader', 'lost reply']) {
        if (cut === 'lost reply' && !due.includes(current)) continue;
        const steps = [
          step('Check earlier submission steps', 'success'),
          step('Inspect the release line', 'success'),
          step('Record release observations', 'success'),
          ...dirs.map(dir => step('Unseen ' + dir, due.includes(dir) ? 'success' : 'skipped')),
        ];
        for (const [i, dir] of dirs.entries()) {
          let read = 'skipped', send = 'skipped';
          if (i < stop) {
            read = 'success';
            if (due.includes(dir)) send = 'success';
          } else if (i === stop) {
            if (cut === 'failed read') read = 'failure';
            if (cut === 'lost reader') read = 'cancelled';
            if (cut === 'lost reply') { read = 'success'; send = 'failure'; }
          }
          steps.push(step('Read ' + dir, read), step('Submit ' + dir, send));
        }
        steps.push(step('Confirm every workspace version on latest', 'skipped'),
          step('Confirm failed read', cut === 'failed read' ? 'success' : 'skipped'));
        const retained = priorEvidence(dirs, steps);
        const firstFree = cut === 'before' || cut === 'failed read' ? stop : stop + 1;
        const afterSend = cut === 'lost reply' ? stop + 1 : stop;
        assert.deepEqual(dirs.filter(dir => !retained.some(r => r.dir === dir)),
          dirs.slice(firstFree).filter(dir => due.includes(dir)));
        assert.deepEqual(retained.filter(r => r.kind === 'attempted').map(r => r.dir),
          dirs.slice(0, afterSend).filter(dir => due.includes(dir)));
      }
    }
  }
});

runDirect(import.meta.url, () => JSON.parse(read('cases.json')).attempts);
