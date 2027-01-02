// SPDX-License-Identifier: Apache-2.0
// @assurance 3 canfail:cited:tools/release-checks/checks.test.mjs — all required cases and their completion checks run in one native suite
import './checks.test.mjs';
import { after, describe } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inventory } from './overlap.mjs';
import { releaseSuite } from './policy.mjs';
import { runCases } from './scenario.mjs';

// A final hook alone can disappear on early exit. The reporter requires
// the suite's own passing event, emitted only after its hooks have run.
// File hooks run after suite success. Record normal completion separately
// so an explicit zero exit cannot skip the end of the file.
let finished = false, drained = false;
after(() => { finished = true; });
process.on('beforeExit', () => { if (finished) drained = true; });
process.once('exit', code => {
  if (code === 0 && !drained) process.exitCode = 1;
});

const expected = inventory(fileURLToPath(new URL('../../', import.meta.url)));
describe(releaseSuite, { concurrency: false }, () => runCases(expected));
