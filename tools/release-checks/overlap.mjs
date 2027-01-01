// SPDX-License-Identifier: Apache-2.0
import { exec, execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { installedInputs, materialize, requireSame, snapshot } from './candidate-tree.mjs';
import { completeRun, reportedPositions } from './policy.mjs';

const exercise = promisify(execFile), ordinary = promisify(exec);
const suite = 'tools/release-checks/checks.test.mjs';
const command = 'node --test ' + suite;

export function boundary(commands) {
  function only(cmd) {
    const i = commands.indexOf(cmd);
    if (i < 0 || commands.lastIndexOf(cmd) !== i) throw new Error('Expected one ' + cmd);
    return i;
  }
  const i = only(command);
  if (i >= only('node tools/npm-drift-check.mjs') || i >= only('npm run test:version-truth'))
    throw new Error('Both live release checks must follow the offline tests');
  return i;
}

// The reviewed cases are independent of the test event stream. Fixed examples
// have a second source of names in the evidence table, checked by the suite.
export function inventory(root) {
  const read = f => readFileSync(join(root, 'tools/release-checks', f), 'utf8');
  const { attempts, checks } = JSON.parse(read('cases.json'));
  const vectors = read('SPEC.md').split('\n').filter(line => line.startsWith('| [M')).flatMap(line => {
    const [, , rule, , ids] = line.split('|').map(s => s.trim());
    return [...ids.matchAll(/`([a-z-]+)`/g)].map(m => rule + ' ' + m[1]);
  });
  if (![attempts, vectors, checks].every(list => Array.isArray(list) && list.length))
    throw new Error('The release test inventory is incomplete');
  return [...attempts, ...vectors, ...checks];
}

// The command has already failed. Keep the case hint separate from the
// native event stream that decides whether the overlap can proceed.
export function failureHint({ status, signal, tap }) {
  const outcome = signal ? 'signal' : Number.isInteger(status) && status > 0
    ? 'exit ' + status : 'no verified exit status';
  let expected;
  try { expected = inventory(fileURLToPath(new URL('../../', import.meta.url))); }
  catch { /* a missing inventory cannot turn a refusal into a pass */ }
  const ids = reportedPositions({ expected, tap });
  return outcome + (ids.length ? ', reported test positions ' + ids.join(', ') : ', test position unavailable');
}

async function observe(cwd, checkout) {
  const run = randomUUID(), expected = inventory(cwd);
  const reporter = pathToFileURL(join(cwd, 'tools/release-checks/results.mjs'));
  reporter.searchParams.set('run', run);
  // One new process for the entire original file. The report goes directly
  // to this parent. No selectors, per-file shards or saved results.
  const { stdout } = await exercise(process.execPath, [
    '--test', '--test-reporter=' + reporter.href, '--test-reporter-destination=stdout',
    '--test-reporter=tap', '--test-reporter-destination=stderr', suite,
  ], { cwd, maxBuffer: 8 * 1024 * 1024 });
  const report = JSON.parse(stdout);
  if (!completeRun({ run, checkout, expected, report }))
    throw new Error('Release test evidence differs from this candidate, invocation or plan');
  return report.plan;
}

// Run the workflow's existing loop, including its ordinary failure reporting.
// Always join the child before removing its working directory.
export async function overlap(gates, workflow, execute) {
  const commands = gates.map(s => s.cmd);
  const position = boundary(commands);
  const source = fileURLToPath(new URL('../../', import.meta.url));
  const candidate = snapshot(source);
  const tmp = mkdtempSync(join(tmpdir(), 'ust-candidate-'));
  const main = join(tmp, 'main'), tests = join(tmp, 'tests');
  let worker;
  try {
    materialize(source, main, candidate);
    materialize(source, tests, candidate);
    const installed = installedInputs(main, candidate);
    const unchanged = () => {
      requireSame(source, candidate.id);
      for (const dir of [main, tests]) {
        requireSame(dir, candidate.id);
        installedInputs(dir, candidate, installed);
      }
    };
    unchanged();
    if (readFileSync(join(main, '.github/workflows/ci.yml'), 'utf8') !== workflow)
      throw new Error('The active workflow changed before the copies were ready');
    worker = observe(tests, candidate.id).then(count => ({ count }), error => ({ error }));
    let next = 0, joined = false;
    await execute(async (i, cmd, record) => {
      if (next !== i || cmd !== commands[i]) throw new Error('Unexpected CI command or order');
      next++;
      // A command failure goes to the usual summary. Failure to establish
      // what ran is different. Stop before the live release checks.
      if (i !== position) return ordinary(cmd, { cwd: main }).catch(record);
      const result = await worker;
      if (result.error) {
        const { code, signal, stderr } = result.error;
        const hint = failureHint({ status: code, signal, tap: stderr });
        throw new Error('No verified release test result (' + hint + '). Check the candidate and run ' + command);
      }
      unchanged();
      joined = true;
      console.log('\n  ' + result.count + ' release tests passed in one process');
    });
    if (!joined || next !== commands.length) throw new Error('Incomplete local CI sequence');
    unchanged();
  } finally {
    await worker;
    rmSync(tmp, { recursive: true, force: true });
  }
}
