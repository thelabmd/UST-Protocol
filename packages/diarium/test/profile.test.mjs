// SPDX-License-Identifier: Apache-2.0
// @assurance 4 canfail:yes — independent expected data and refusals, exercised through the installed writer's CLI
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { contentHash, verifyJson } from 'ust-protocol';
import { additions, standardPaths } from '../bin/entry.mjs';

const load = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const cli = fileURLToPath(new URL('../bin/diarium.mjs', import.meta.url));
const { vectors, policySamples, policyCases } = JSON.parse(load('vectors.json'));

test('M1–M6 ↔ S1–S6 ↔ code ↔ named vectors, with no orphan on either side', () => {
  const model = load('MODEL.md'), spec = load('SPEC.md');
  const code = load('bin/entry.mjs') + '\n' + load('bin/diarium.mjs');
  const rows = spec.split('\n').filter((s) => s.startsWith('| [M'));
  const numbers = (s) => [...s.matchAll(/^## [MS](\d+)\. /gm)].map((m) => m[1]);
  assert.ok(rows.length > 0);
  assert.deepEqual(numbers(model), numbers(spec));
  assert.equal(rows.length, numbers(model).length);
  const links = [];
  for (const [i, row] of rows.entries()) {
    const [, link, rule, names, ids] = row.split('|').map((s) => s.trim());
    const n = numbers(model)[i];
    const heading = model.split('\n').find((s) => s.startsWith('## M' + n + '. '));
    const slug = heading.slice(3).toLowerCase().replace('.', '').replaceAll(' ', '-');
    assert.equal(link, '[M' + n + '](./MODEL.md#' + slug + ')');
    assert.equal(rule, 'S' + n);
    const inline = (cell) => [...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    assert.ok(inline(names).length && inline(ids).length);
    for (const name of inline(names)) {
      assert.ok(code.includes('function ' + name + '(') || code.includes("cmd === '" + name + "'"), name);
    }
    for (const id of inline(ids)) links.push(rule + '/' + id);
  }
  assert.equal(new Set(vectors.map((v) => v.id)).size, vectors.length);
  assert.deepEqual(links.sort(), vectors.map(({ id, rule }) => rule + '/' + id).sort());
});

test('S2 compares all six policy cases for every standard field and a custom partition', () => {
  const paths = Object.keys(policySamples);
  const table = load('SPEC.md').split('## S2.')[1].split('## S3.')[0].split('\n').filter((l) => l.startsWith('| `'));
  const spec = table.flatMap((l) => [...l.matchAll(/`([^`]+)`/g)].map((m) => m[1]));
  assert.deepEqual(spec.sort(), [...standardPaths, 'partitions.<name>'].sort());
  assert.deepEqual(paths.sort(), [...standardPaths, 'partitions.review'].sort());
  const cases = policyCases.map(({ mode, present }) => mode + '/' + present);
  assert.deepEqual(cases.sort(), ['disabled/false', 'disabled/true', 'optional/false', 'optional/true', 'required/false', 'required/true']);
  for (const path of paths) {
    const [group, field] = path.split('.');
    const value = policySamples[path];
    for (const { mode, present, accept } of policyCases) {
      const input = present ? { [group]: { [field]: value } } : {};
      const run = () => additions(input, { '*': 'disabled', [path]: mode });
      if (!accept) {
        assert.throws(run, (e) => e.message.includes(path + ' is ' + mode));
      } else {
        const name = group === 'partitions' ? field : group;
        const saved = group === 'partitions' ? value : { [field]: value };
        assert.deepEqual(run(), present ? { [name]: { kind: 'captured', value: saved } } : {});
      }
    }
  }
});

function compare(record, data) {
  assert.deepEqual(record.state.data, data);
  assert.deepEqual(Object.keys(record.state.hashes).sort(), Object.keys(data).sort());
}

test('the CLI reproduces the portable vectors in order and preserves every accepted prefix', async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'diarium-profile-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const store = join(cwd, 'diarium'), queue = join(store, '.pending');
  mkdirSync(queue, { recursive: true });
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], {
    cwd, env: { HOME: cwd, PATH: dirname(process.execPath) }, encoding: 'utf8', stdio: 'pipe',
  });
  const save = (path, data) => writeFileSync(path, JSON.stringify(data) + '\n');
  const files = () => readdirSync(store).filter((f) => f.endsWith('.ust.json'));
  const prefix = new Map(), records = new Map();
  let head;
  for (const { id, input, expected } of vectors) {
    await t.test(id, () => {
      assert.match(input.ref, /^DEMO-\d+$/);
      assert.notEqual(Object.hasOwn(expected, 'reject'), Object.hasOwn(expected, 'data'));
      const pending = join(queue, input.ref + '.json');
      const args = ['write', input.ref, 'note', ...(input.flags ?? [])];
      writeFileSync(join(store, 'rules.md'), input.rules);
      save(join(store, 'settings.json'), { sources: [], cursors: {}, fields: input.fields });
      writeFileSync(join(cwd, 'note'), input.body);
      if (input.meta) {
        save(join(cwd, 'input.json'), input.meta);
        args.push('--meta', 'input.json');
      }
      if (input.pending) save(pending, input.pending);
      const before = input.pending && readFileSync(pending);
      const result = run(...args);
      for (const [file, bytes] of prefix) assert.ok(readFileSync(join(store, file)).equals(bytes), 'changed prefix');
      const added = files().filter((f) => !prefix.has(f));
      if (Object.hasOwn(expected, 'reject')) {
        assert.equal(result.status, 1);
        assert.ok(expected.reject.length && result.stderr.includes(expected.reject), 'wrong refusal for ' + id);
        assert.deepEqual(added, []);
        if (before) assert.ok(readFileSync(pending).equals(before));
        return;
      }
      assert.equal(result.status, 0);
      assert.equal(added.length, 1);
      assert.ok(!existsSync(pending));
      const bytes = readFileSync(join(store, added[0]));
      assert.equal(verifyJson(bytes, { context: 'data' }).result, 'VALID:LIGHT');
      const record = JSON.parse(bytes);
      compare(record, expected.data);
      assert.equal(record.state.provenance?.prev, head);
      if (input.pending) assert.notEqual(record.state.time.generated_at, input.pending.at);
      if (expected.sameSignerAs) {
        const prior = records.get(expected.sameSignerAs);
        assert.ok(prior && prior.sig.pub === record.sig.pub);
        assert.notDeepEqual(prior.state.data.author, record.state.data.author);
      }
      head = contentHash(record);
      prefix.set(added[0], bytes);
      records.set(id, record);
    });
  }
  const read = run('read', '--depth', 'all', '--json');
  assert.equal(read.status, 0);
  assert.deepEqual(JSON.parse(read.stdout).map(contentHash), [...records.values()].map(contentHash));

  // Negative control. A reader dropping an application partition must fail even with a valid entry.
  const review = records.get('portable-review');
  const wrong = structuredClone(review.state.data);
  delete wrong.review;
  assert.throws(() => compare(review, wrong), assert.AssertionError);
});
