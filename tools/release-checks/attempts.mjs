// SPDX-License-Identifier: Apache-2.0
// S17. GitHub retains the step outcomes when a hosted runner disappears.
// A local file only sequences steps inside one job. It is never the source of
// history for the next job.
import { execFileSync } from 'node:child_process';
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { isAbsolute, join } from 'node:path';
import { payloadMatches, releaseScope, retainedEvidence, submissionSteps } from './policy.mjs';
import { contentId, packageFiles } from './registry.mjs';
import { journal } from './observations.mjs';

const repository = 'thelabmd/UST-Protocol';
// Last reconciled release, including a failed final read-back, #189.
// https://github.com/thelabmd/UST-Protocol/issues/189#issuecomment-8229262075
const boundary = { workflow: 328395778, number: 21, id: 52802137765 };
const positive = (v) => Number.isSafeInteger(v) && v > 0;
const revision = (v) => typeof v === 'string' && /^[a-f0-9]{40}$/.test(v);

function requireEvidence(ok) {
  if (!ok) throw new Error('Missing or inconsistent release history');
}

// Public metadata only. Never fetch logs or follow a redirect. A failed
// request, a rate limit or a truncated page set cannot establish absence.
async function pages(endpoint, field) {
  const items = [];
  let total;
  for (let page = 1; ; page++) {
    const url = 'https://api.github.com/repos/' + repository + '/actions/' + endpoint + '&page=' + page;
    const response = await fetch(url, {
      redirect: 'error', signal: AbortSignal.timeout(30_000),
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'ust-release-check' },
    });
    requireEvidence(response.ok);
    const value = await response.json();
    if (page === 1) total = value.total_count;
    requireEvidence(positive(total) && total === value.total_count && Array.isArray(value[field]) &&
      value[field].length > 0 && value[field].length <= 100);
    items.push(...value[field]);
    if (items.length === total) return items;
    requireEvidence(items.length < total && value[field].length === 100);
  }
}

// Bind the public step conclusions to their positions before projecting a
// single workspace. Extra setup and cleanup steps provide no evidence.
export function priorEvidence(order, steps) {
  const names = ['Check earlier submission steps', 'Inspect the release line', 'Record release observations',
    ...order.map(dir => 'Unseen ' + dir),
    ...order.flatMap(dir => ['Read ' + dir, 'Submit ' + dir]),
    'Confirm every workspace version on latest', 'Confirm failed read'];
  const records = steps.filter(s => names.includes(s.name) || /^(Unseen|Read|Submit) /.test(s.name));
  requireEvidence(records.length === names.length && records.every((s, i) =>
    s.name === names[i] && s.status === 'completed' &&
    ['success', 'failure', 'timed_out', 'cancelled', 'skipped'].includes(s.conclusion)));
  const at = name => records.find(s => s.name === name).conclusion;
  const sends = submissionSteps({ order, steps: records.filter(s => s.name.startsWith('Submit ')) });
  requireEvidence(sends !== null);
  const [history, plan, evidence] = names.slice(0, 3).map(at);
  const failedRead = at('Confirm failed read');
  if (failedRead !== 'skipped') {
    requireEvidence(order.filter(dir => at('Read ' + dir) === 'failure').length === 1);
  }
  let stopped = plan !== 'success' || evidence !== 'success';
  const retained = [];
  for (const dir of order) {
    const read = at('Read ' + dir), submit = at('Submit ' + dir);
    if (stopped) requireEvidence(read === 'skipped' && submit === 'skipped');
    const kind = retainedEvidence({ history, plan, evidence,
      unseen: at('Unseen ' + dir), read, submit, failedRead });
    requireEvidence(kind !== null && (kind === 'attempted') === sends.includes(dir));
    if (kind !== 'unseen') retained.push({ dir, kind });
    if (read !== 'success' || !['success', 'skipped'].includes(submit)) stopped = true;
  }
  if (stopped) requireEvidence(at('Confirm every workspace version on latest') === 'skipped');
  return retained;
}

async function previousSteps(order, current) {
  const runs = await pages('workflows/release.yml/runs?per_page=100', 'workflow_runs');
  const byNumber = new Map();
  for (const run of runs) {
    requireEvidence(run.workflow_id === boundary.workflow && run.path === '.github/workflows/release.yml' &&
      run.repository?.full_name === repository && positive(run.id) && positive(run.run_number) &&
      positive(run.run_attempt) && revision(run.head_sha) && !byNumber.has(run.run_number));
    byNumber.set(run.run_number, run);
  }
  const last = byNumber.get(boundary.number);
  const here = byNumber.get(current.number);
  requireEvidence(last?.id === boundary.id && last.run_attempt === 1 &&
    here?.id === current.id && here.run_attempt === 1 && here.head_sha === current.sha &&
    here.event === 'workflow_dispatch' && here.status === 'in_progress' &&
    new Set(runs.map((r) => r.id)).size === runs.length &&
    runs.every((r) => r.run_number <= current.number || ['queued', 'waiting', 'pending', 'requested'].includes(r.status)));
  const prior = [];
  for (let n = boundary.number + 1; n < current.number; n++) {
    const run = byNumber.get(n);
    requireEvidence(run?.status === 'completed' && run.event === 'workflow_dispatch');
    const jobs = await pages('runs/' + run.id + '/jobs?filter=all&per_page=100', 'jobs');
    const attempts = new Set();
    for (const job of jobs) {
      requireEvidence(job.run_id === run.id && job.head_sha === run.head_sha && job.name === 'release' &&
        job.status === 'completed' && positive(job.run_attempt) && job.run_attempt <= run.run_attempt &&
        !attempts.has(job.run_attempt) && Array.isArray(job.steps));
      attempts.add(job.run_attempt);
      for (const item of priorEvidence(order, job.steps)) prior.push({ sha: run.head_sha, ...item });
    }
    requireEvidence(attempts.size === run.run_attempt);
  }
  return prior;
}

// Look up the old manifest, even when the new checkout still has the same
// package name. A version bump must neither erase a past attempt nor inherit it.
function coordinate({ sha, dir }, order) {
  requireEvidence(revision(sha) && order.includes(dir));
  const pkg = JSON.parse(execFileSync('git', ['show', sha + ':' + dir + '/package.json'],
    { encoding: 'utf8', stdio: 'pipe', timeout: 15_000 }));
  requireEvidence(typeof pkg.name === 'string' && /^(?:@[a-z0-9-]+\/)?[a-z0-9-]+$/.test(pkg.name) &&
    typeof pkg.version === 'string' && /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(pkg.version));
  return pkg.name + '@' + pkg.version;
}

// The workflow supplies only its public run identity and an isolated job
// directory. Do not copy the runner environment into the release journal.
export function releaseJob(order, line, directory, identity) {
  requireEvidence(typeof directory === 'string' && isAbsolute(directory));
  const current = identity;
  requireEvidence(positive(current?.id) && positive(current?.number) &&
    current.number > boundary.number && revision(current.sha) && current.attempt === 1);
  const binding = JSON.stringify([current, order, line.map((p) => [p.name, p.version])]);
  const log = journal(directory, binding);
  const { root, save, read, has } = log;
  const archivePath = i => join(root, 'candidate-' + i + '.tgz');
  function candidate(i) {
    const file = archivePath(i);
    const { archive, files } = read('payload-' + i);
    requireEvidence(lstatSync(file).isFile());
    const stored = contentId(readFileSync(file));
    const checkout = packageFiles(line[i].cwd, Object.keys(files));
    if (!payloadMatches({ archive, stored, files, checkout })) throw new Error('Changed release archive or checkout');
    return file;
  }
  const planAt = index => {
    const plan = read('plan');
    requireEvidence(Array.isArray(plan) && plan.length === order.length &&
      plan.every(v => v === 'skip' || v === 'publish') && order[index]);
    if (index > 0) requireEvidence(read('confirmed-' + (index - 1)) === true);
    return plan[index];
  };
  return {
    async collect() {
      const checkout = execFileSync('git', ['rev-parse', 'HEAD'],
        { encoding: 'utf8', stdio: 'pipe', timeout: 15_000 }).trim();
      requireEvidence(checkout === current.sha);
      // Resolve old coordinates before even the first registry query. A
      // missing manifest means we do not know which versions to protect.
      const prior = await previousSteps(order, current);
      const seen = new Set(), attempted = new Set();
      for (const item of prior) {
        (item.kind === 'attempted' ? attempted : seen).add(coordinate(item, order));
      }
      mkdirSync(root, { mode: 0o700 });
      save('history', { seen: [...seen], attempted: [...attempted] });
    },
    scope(record, tracker) {
      const { seen, attempted } = read('history');
      const inventory = line.map(p => p.name + '@' + p.version);
      const scope = releaseScope({ inventory, record, admitted: read('admitted'), tracker, seen, attempted,
        delivery: log.snapshot('delivery'), comparison: log.snapshot('comparison') });
      requireEvidence(scope !== null);
      save('scope', scope);
      return scope;
    },
    lookup: log.lookup,
    retain(index, bytes, files) {
      requireEvidence(read('scope')[index] === 'fresh');
      writeFileSync(archivePath(index), bytes, { flag: 'wx', mode: 0o400 });
      save('payload-' + index, { archive: contentId(bytes), files });
      candidate(index);
    },
    prepare(actions) {
      const scope = read('scope');
      requireEvidence(actions.length === order.length && actions.every((action, i) =>
        action === 'skip' || (action === 'publish' && scope[i] === 'fresh' && log.unseen(i))));
      save('plan', actions);
    },
    // This also runs after an ordinary gate or packing failure. Do not lose
    // earlier positive observations when a later operation failed.
    evidence() {
      read('history');
      const actions = has('plan') ? read('plan') : [];
      const unseen = order.map((_, i) => log.unseen(i) && actions[i] !== 'skip');
      save('evidence', unseen);
      return unseen;
    },
    witness(index) {
      requireEvidence(read('evidence')[index] === true && log.unseen(index));
      save('unseen-' + index, true);
    },
    beforeRead(index) {
      const action = planAt(index);
      if (action === 'publish') requireEvidence(read('unseen-' + index) === true);
      return action;
    },
    ready(index) {
      requireEvidence(planAt(index) === 'publish' && read('last-' + index) === 'pending');
      candidate(index);
      save('ready-' + index, true);
    },
    readFailed(index) {
      return has('last-' + index) && read('last-' + index) === 'unavailable';
    },
    failedRead() {
      const failed = order.map((_, i) => i).filter(i => has('last-' + i) && read('last-' + i) === 'unavailable');
      requireEvidence(failed.length === 1);
      const [i] = failed;
      planAt(i);
      requireEvidence(!has('started-' + i) && !has('confirmed-' + i));
    },
    begin(index, record) {
      requireEvidence(isDeepStrictEqual(record, read('admitted')));
      requireEvidence(planAt(index) === 'publish' && read('scope')[index] === 'fresh' &&
        read('unseen-' + index) === true && read('last-' + index) === 'pending' &&
        read('ready-' + index) === true);
      // Exclusive before npm. No fallible registry lookup shares this step.
      const file = candidate(index);
      save('started-' + index, true);
      return file;
    },
    confirm(index) { save('confirmed-' + index, true); },
    finish() { requireEvidence(read('confirmed-' + (order.length - 1)) === true); },
  };
}
