// SPDX-License-Identifier: Apache-2.0
// S17. GitHub retains the step outcomes when a hosted runner disappears.
// A local file only sequences steps inside one job. It is never the source of
// history for the next job.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { submissionSteps } from './policy.mjs';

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
      const steps = job.steps.filter((step) => step.name.startsWith('Submit '));
      const dirs = submissionSteps({ order, steps });
      requireEvidence(dirs !== null);
      for (const dir of dirs) prior.push({ sha: run.head_sha, dir });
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
  const root = join(directory, 'ust-publication');
  const current = identity;
  requireEvidence(positive(current?.id) && positive(current?.number) &&
    current.number > boundary.number && revision(current.sha) && current.attempt === 1);
  const binding = JSON.stringify([current, order, line.map((p) => [p.name, p.version])]);
  const save = (name, value) => writeFileSync(join(root, name), JSON.stringify({ binding, value }),
    { flag: 'wx', mode: 0o600 });
  const read = (name) => {
    const saved = JSON.parse(readFileSync(join(root, name), 'utf8'));
    requireEvidence(saved.binding === binding);
    return saved.value;
  };
  return {
    async collect() {
      const checkout = execFileSync('git', ['rev-parse', 'HEAD'],
        { encoding: 'utf8', stdio: 'pipe', timeout: 15_000 }).trim();
      requireEvidence(checkout === current.sha);
      const prior = await previousSteps(order, current);
      mkdirSync(root, { mode: 0o700 });
      save('history', prior);
    },
    history() {
      const prior = read('history');
      requireEvidence(Array.isArray(prior));
      return new Set(prior.map((item) => coordinate(item, order)));
    },
    prepare(actions) { save('plan', actions); },
    begin(index) {
      const plan = read('plan');
      requireEvidence(Array.isArray(plan) && plan.length === order.length &&
        plan.every((v) => v === 'skip' || v === 'publish'));
      if (index > 0) requireEvidence(read('confirmed-' + (index - 1)) === true);
      // Exclusive creation happens before a possible npm write, even on a
      // second process in the same runner. The next step needs confirmation.
      save('started-' + index, true);
      return plan[index];
    },
    confirm(index) { save('confirmed-' + index, true); },
    finish() { requireEvidence(read('confirmed-' + (order.length - 1)) === true); },
  };
}
