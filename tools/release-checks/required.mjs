// SPDX-License-Identifier: Apache-2.0
// @assurance 3 canfail:cited:tools/release-checks/checks.test.mjs — native test outcomes against the reviewed release inventory
import { tap } from 'node:test/reporters';
import { fileURLToPath } from 'node:url';
import { inventory } from './overlap.mjs';
import { completedPlan } from './policy.mjs';
import { terminalResults } from './results.mjs';

// This reporter lives outside the suite. Even an empty test file can
// exit with status zero and cannot be trusted to run its own hooks.
export default async function* required(events) {
  const expected = inventory(fileURLToPath(new URL('../../', import.meta.url)));
  const results = terminalResults();
  async function* checked() {
    for await (const event of events) {
      results.record(event);
      yield event;
    }
  }
  yield* tap(checked());
  if (!completedPlan({ expected, report: results.finish() }))
    throw new Error('Terminal results differ from the required release test plan');
}
