// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { after, afterEach, test as register } from 'node:test';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';

// Collect declarations first. The workflow entry owns the enclosing
// suite and its hooks even if the test file changes its own setup.
const cases = [];
let scheduled = false;
export function test(name, body) {
  if (scheduled || arguments.length !== 2 || typeof body !== 'function' || body.length > 1)
    throw new TypeError('Expected a named release test with a synchronous or promise-returning body');
  cases.push({ name, body });
}

export function runCases(expected, focused = false) {
  assert.ok(!scheduled, 'Duplicate release test schedule');
  scheduled = true;
  assert.deepEqual(cases.map(c => c.name), expected, 'Unexpected release test declarations');
  const entered = [], returned = [], finished = [];
  afterEach(t => { finished.push(t.name); });
  after(() => {
    assert.ok(finished.length, 'Empty release test selection');
    assert.deepEqual(entered, returned, 'Unfinished release test body');
    assert.deepEqual(returned, finished, 'Missing release test completion');
    assert.deepEqual(finished, focused ? expected.filter(n => finished.includes(n)) : expected,
      'Release tests differ from cases.json and the evidence table');
  });
  for (const { name, body } of cases) {
    register(name, async t => {
      entered.push(t.name);
      const result = body(t);
      // Calling a generator constructs an iterator without running its body.
      if (result !== undefined && (!types.isPromise(result) || await result !== undefined))
        throw new TypeError('A release test must finish without returning a value');
      returned.push(t.name);
    });
  }
}

// A file selected directly by a developer is diagnostic only. It cannot
// supply the native suite event required by either acceptance path.
export function runDirect(url, inventory) {
  if (fileURLToPath(url) !== process.argv[1]) return;
  const focused = process.execArgv.some(arg => /^--test-name-pattern(?:=|$)/.test(arg));
  runCases(inventory(), focused);
}
