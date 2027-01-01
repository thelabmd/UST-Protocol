// SPDX-License-Identifier: Apache-2.0
import { fileURLToPath } from 'node:url';
import { snapshot } from './candidate-tree.mjs';

// Node 20 and 22 differ in their summaries of an empty test file. Count
// only terminal, top-level successes and require a matching native plan.
export async function collect(events) {
  const passed = [];
  let plan, error = false;
  for await (const { type, data } of events) {
    if (type === 'test:plan') {
      if (plan !== undefined || data.nesting !== 0) error = true;
      plan = data.count;
    }
    if (type === 'test:fail' || (type === 'test:summary' && !data.success)) error = true;
    if (type !== 'test:pass') continue;
    if (data.nesting !== 0 || 'skip' in data || 'todo' in data || !data.file) error = true;
    else passed.push(data.name);
  }
  if (error || !Number.isSafeInteger(plan) || plan < 1 || plan !== passed.length)
    throw new Error('Unsuccessful or incomplete release tests');
  return { passed, plan };
}

export default async function* observe(events) {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const run = new URL(import.meta.url).searchParams.get('run');
  const start = snapshot(root).id;
  const result = await collect(events);
  yield JSON.stringify({ run, start, end: snapshot(root).id, ...result });
}
