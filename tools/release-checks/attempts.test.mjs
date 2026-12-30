// SPDX-License-Identifier: Apache-2.0
// The command, package order and step names come from the release workflow.
// The registry and Actions history survive a restart. The runner filesystem
// does not. No test can fall through to the system npm, git or GitHub.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  chmodSync, copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const read = (file) => readFileSync(new URL(file, import.meta.url), 'utf8');
const workflow = read('../../.github/workflows/release.yml');
const commands = [...workflow.matchAll(/^      - name: (.+)\n        if: inputs\.mode == 'publish' && !inputs\.dry-run\n        run: node tools\/publish-line\.mjs --job "\$RUNNER_TEMP" "\$UST_RELEASE_RUN"(.*)$/gm)]
  .map(([, name, args]) => ({ name, args: args.trim().split(' ').filter(Boolean) }));
const dirs = [...read('../publish-line.mjs').matchAll(/'(packages\/[a-z0-9-]+)'/g)].map((m) => m[1]);

test('one visible submission step per ordered workspace, with separate preflight and final checks', () => {
  assert.deepEqual([...dirs].sort(), JSON.parse(read('../../package.json')).workspaces.slice().sort());
  assert.deepEqual(commands.map((c) => c.args),
    [['--history'], [], ...dirs.map((dir) => ['--submit', dir]), ['--verify']]);
  assert.deepEqual(commands.slice(2, -1).map((c) => c.name), dirs.map((d) => 'Submit ' + d));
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
  for (const file of ['publish-line.mjs', 'release-checks/policy.mjs', 'release-checks/registry.mjs', 'release-checks/attempts.mjs']) {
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
  }

  function execute(args, options = {}) {
    const live = args === null;
    const run = runRecord(22 + previous.length);
    const cwd = mkdtempSync(join(root, 'runner-'));
    cpSync(base, cwd, { recursive: true });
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
    for (const step of recipe) {
      if (status !== 0 || (options.dryRun && step !== recipe[0])) {
        steps.push({ name: step.name, status: 'completed', conclusion: 'skipped', started_at: '2026-12-30T00:00:00Z' });
        continue;
      }
      const prefix = live && !options.dryRun ? ['--job', cwd, identity] : [];
      const r = spawnSync(process.execPath, ['--import', join(bin, 'offline.mjs'), 'tools/publish-line.mjs', ...prefix, ...step.args], {
        cwd, encoding: 'utf8', timeout: 60_000, env: { HOME: cwd, TMPDIR: cwd, PATH: bin },
      });
      assert.ifError(r.error);
      assert.equal(r.signal, null);
      status = r.status;
      out += r.stdout + r.stderr;
      steps.push({ name: step.name, status: 'completed', conclusion: status === 0 ? 'success' : 'failure' });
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
    return { status, out, calls, writes: calls.filter((s) => s.startsWith('publish-')),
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
  assert.match(r.out, /10\/10 target versions confirmed/);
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
  assert.ok(uncertain.calls.every((s) => s.startsWith('view ')));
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
    assert.ok(restart.calls.every((s) => s.startsWith('view ')));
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
  for (const parts of [[commands[2]], [...commands.slice(0, 2), commands[3]],
    [...commands.slice(0, 3), commands[2]], [...commands.slice(0, 2), commands.at(-1)]]) {
    const f = publisherFixture(t);
    pending(f.line.diarium);
    const r = f.dispatch({ commands: parts });
    assert.equal(r.status, 1, r.out);
    assert.deepEqual(r.writes, []);
  }
  const f = publisherFixture(t);
  for (const args of [[], ['--verify'], ['--history'], ['--submit', dirs[0]],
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
  assert.match(r.out, /published archive differs/);
});
