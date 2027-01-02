// SPDX-License-Identifier: Apache-2.0
import { fileURLToPath } from 'node:url';
import { snapshot } from './candidate-tree.mjs';
import { releaseSuite } from './policy.mjs';

const scenario = fileURLToPath(new URL('./scenario.mjs', import.meta.url));
const entry = fileURLToPath(new URL('./suite.mjs', import.meta.url));

// S25. Native case passes, the inner plan, the suite pass and the outer
// plan arrive in that order. A successful summary cannot erase a failure.
// Keep consuming events on error so the ordinary TAP report is complete.
export function terminalResults() {
  const passed = [];
  let phase = 'cases', plan, suite, roots, error = false;
  function record({ type, data }) {
    if (type === 'test:fail' || (type === 'test:summary' && data?.success !== true)) error = true;
    if (type !== 'test:plan' && type !== 'test:pass') return;
    if (!data || 'skip' in data || 'todo' in data) {
      error = true;
      return;
    }
    if (type === 'test:plan') {
      if (phase === 'cases' && data.nesting === 1 && data.file === entry &&
          passed.length > 0 && data.count === passed.length) {
        plan = data.count;
        phase = 'suite';
      } else if (phase === 'root' && data.nesting === 0 && data.count === 1) {
        roots = data.count;
        phase = 'done';
      } else error = true;
      return;
    }
    if (phase === 'cases' && data.nesting === 1 && data.file === scenario &&
        data.testNumber === passed.length + 1 && data.details?.type !== 'suite') {
      passed.push(data.name);
    } else if (phase === 'suite' && data.nesting === 0 && data.file === entry &&
        data.testNumber === 1 && data.details?.type === 'suite' && data.name === releaseSuite) {
      suite = data.name;
      phase = 'root';
    } else error = true;
  }
  function finish() {
    if (error || phase !== 'done') throw new Error('Unsuccessful or incomplete release tests');
    return { passed, plan, suite, roots };
  }
  return { record, finish };
}

export async function collect(events) {
  const results = terminalResults();
  for await (const event of events) results.record(event);
  return results.finish();
}

export default async function* observe(events) {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const run = new URL(import.meta.url).searchParams.get('run');
  const start = snapshot(root).id;
  const result = await collect(events);
  yield JSON.stringify({ run, start, end: snapshot(root).id, ...result });
}
