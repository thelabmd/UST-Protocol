// SPDX-License-Identifier: Apache-2.0
// @assurance 3 canfail:yes — the order is explicit and the release tests intercept every npm invocation.
// The workflow dispatches this script after the CI mirror has passed. Round 186
// made latest the only maintained tag. The separate promotion step from #87
// is retired. A registry write is irreversible even if the read-back fails.
import { execFileSync } from 'node:child_process';
import { readFileSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { observe, packageFiles, publishedDifferences } from './release-checks/registry.mjs';
import { PARTIAL_RELEASE, deliveryRecord, publishAction, submissionAction } from './release-checks/policy.mjs';
import { releaseJob } from './release-checks/attempts.mjs';

const argv = process.argv.slice(2);
const hosted = argv[0] === '--job';
const args = hosted ? argv.slice(3) : argv;

const ROOT = fileURLToPath(new URL('../', import.meta.url));
// Topological: a dependent is never published before the sibling version it declares, or `npm i` resolves a
// package whose dependency does not exist yet.
const ORDER = [
  'packages/ust-protocol', 'packages/ust-mcp', 'packages/ust-web-signer', 'packages/ust-light',
  // round 238 — rfc6962-verify BEFORE rekor-verify: the construction connector moved out of the log client in
  // round 236 and rekor-verify now declares a dependency on it (and imports it, for its own inclusionProof climb).
  // Published the other way round, `npm i @ust-protocol/rekor-verify` resolves a dependency that does not exist yet.
  'packages/ust-rfc6962-verify',
  'packages/ust-ots-verify', 'packages/ust-rekor-verify', 'packages/diarium', 'packages/ust-operator',
  'packages/ust-cli',
];
const line = ORDER.map((dir) => {
  const cwd = join(ROOT, dir);
  const { name, version } = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8'));
  return { cwd, name, version };
});

// npm pack writes only into this invocation's temporary directory. A dry run
// never needs a registry lookup, a publish hook or a tag operation.
function checkPackage({ cwd, name, version }, retain) {
  const work = mkdtempSync(join(tmpdir(), 'ustpub-'));
  const run = (cmd, argv) => execFileSync(cmd, argv, { cwd, encoding: 'utf8', stdio: 'pipe' }).trim();
  try {
    const tgz = run('npm', ['pack', '--silent', '--ignore-scripts', '--pack-destination', work]).split('\n').pop();
    run('tar', ['-xzf', join(work, tgz), '-C', work]);
    const pkg = JSON.parse(readFileSync(join(work, 'package', 'package.json'), 'utf8'));
    if (pkg.name !== name || pkg.version !== version) throw new Error('Unexpected package coordinate');
    const main = join(work, 'package', pkg.main ?? 'index.mjs');
    const siblings = Object.keys(pkg.dependencies ?? {}).some((d) => d === 'ust-protocol' || d.startsWith('@ust-protocol/'));
    if (!existsSync(main)) {
      if (pkg.main || !pkg.bin) throw new Error('Missing module entry');
      console.log('   CLI only, no module to load');
    } else if (siblings) {
      // Sibling modules are absent from an isolated extraction.
      run(process.execPath, ['--check', main]);
      console.log('   Module parses, sibling imports require an installation');
    } else {
      const probe = 'import(process.argv[1]).then(m => console.log(Object.keys(m).length))';
      const count = run(process.execPath, ['-e', probe, pathToFileURL(main).href]);
      console.log('   Module loads, ' + count + ' exports');
    }
    const files = run('tar', ['-tzf', join(work, tgz)]).split('\n').filter(Boolean);
    if (retain) retain(readFileSync(join(work, tgz)), packageFiles(join(work, 'package')));
    console.log('   ' + files.length + ' files');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function inspect(pkg, evidence, lookup = observe) {
  try {
    const observation = lookup(pkg);
    const action = publishAction({ args: [], version: pkg.version, observation });
    return { pkg, evidence, action: submissionAction({ action, evidence }) };
  } catch {
    return { pkg, action: 'reject' };
  }
}

function requireReady(observations, preparing = false) {
  let partial = false, blocked = false;
  for (const { pkg, action, evidence } of observations) {
    if (action === 'skip' || (preparing && action === 'publish')) continue;
    if (action === 'lagging') partial = true;
    else blocked = true;
    const waiting = evidence === 'seen' ? 'no fresh permission, no further writes'
      : 'unconfirmed attempt, no further writes';
    const reason = action === 'wait' ? waiting : action;
    console.error(pkg.name + '@' + pkg.version + ' not confirmed on latest (' + reason + ')');
  }
  if (blocked || partial) process.exit(blocked ? 1 : PARTIAL_RELEASE);
}

// Do not extend an ambiguous write into a second one. The total scheduled
// delay is 180 s. An error stops immediately, regardless of the budget left.
function waitForVisibility(first) {
  let seen = first;
  for (const seconds of [2, 4, 8, 16, 30, 30, 30, 30, 30]) {
    if (seen.action !== 'wait' && seen.action !== 'lagging') break;
    execFileSync('sleep', [String(seconds)]);
    seen = inspect(seen.pkg, first.evidence);
  }
  return seen;
}

async function checkPublished(pkg) {
  if ((await publishedDifferences(pkg, pkg.cwd)).length) {
    console.error(pkg.name + '@' + pkg.version + ' published archive differs from this checkout');
    process.exit(1);
  }
}

function currentDecision() {
  const inventory = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).workspaces;
  if (!Array.isArray(inventory) || inventory.length !== ORDER.length ||
      new Set(inventory).size !== ORDER.length || ORDER.some(dir => !inventory.includes(dir))) {
    throw new Error('Release order and workspace inventory differ');
  }
  return deliveryRecord({
    changelog: readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8'),
    version: line.find(pkg => pkg.name === 'ust-protocol').version,
  });
}

async function prepare(job) {
  const record = currentDecision();
  const tracker = JSON.parse(readFileSync(join(ROOT, 'tools/tracker-state.json'), 'utf8'));
  const scope = job.scope(record, tracker);
  const observations = line.map((pkg, i) => inspect(pkg, scope[i], p => job.lookup('plan', p)));
  // An unrelated read error must still block a line with an invisible attempt.
  if (observations.some((o) => o.action === 'reject')) requireReady(observations, true);
  for (const [i, seen] of observations.entries()) {
    if (seen.action !== 'wait') continue;
    observations[i] = waitForVisibility(seen);
    if (observations[i].action === 'reject') requireReady(observations, true);
  }
  requireReady(observations, true);
  // An earlier CI check could have seen a 404 for a now-visible version.
  // A local failure in a later package must leave every submission step unstarted.
  for (const [i, seen] of observations.entries()) {
    if (seen.action === 'skip') await checkPublished(seen.pkg);
    else checkPackage(seen.pkg, (bytes, files) => job.retain(i, bytes, files));
  }
  job.prepare(observations.map((o) => o.action));
  console.log('Release plan checked. No packages published in preflight.');
}

async function recheck(job, index) {
  const pkg = line[index];
  const planned = job.beforeRead(index);
  const seen = inspect(pkg, planned === 'publish' ? 'fresh' : 'seen', p => job.lookup('last', p));
  if (seen.action === 'reject' && job.readFailed(index)) console.log('suspended=yes');
  requireReady([seen], true);
  if (seen.action === 'publish') {
    job.ready(index);
    console.log('send=yes');
    return;
  }
  if (planned === 'publish') await checkPublished(pkg);
  job.confirm(index);
  console.error('Already on latest. No submission needed for ' + pkg.name);
}

async function submit(job, index) {
  const pkg = line[index];
  const file = job.begin(index, currentDecision());
  console.log('Submitting ' + pkg.name + '@' + pkg.version + ' on latest');
  try {
    execFileSync('npm', ['publish', file, '--ignore-scripts', '--workspaces=false', '--tag', 'latest'],
      { cwd: pkg.cwd, stdio: 'pipe' });
  } catch {
    console.error('Submission outcome uncertain. Stop and verify before resuming.');
    process.exit(1);
  }
  console.log('Submission acknowledged. Waiting for the exact version and latest.');
  requireReady([waitForVisibility(inspect(pkg, 'acknowledged'))]);
  await checkPublished(pkg);
  job.confirm(index);
}

function main() {
  const mode = publishAction({ args, order: ORDER });
  if (mode === 'reject' || (hosted ? mode === 'pack' : mode !== 'pack')) {
    console.error('Unknown release command. Use --dry-run to check packages locally.');
    process.exit(1);
  }
  if (mode === 'pack') {
    for (const pkg of line) checkPackage(pkg);
    console.log('Dry run complete. No versions were published.');
    return;
  }
  const identity = /^(\d+)\/(\d+)\/(\d+)\/([0-9a-f]{40})$/.exec(argv[2]);
  if (!identity) throw new Error('Invalid run identity');
  const [, id, number, attempt, sha] = identity;
  const job = releaseJob(ORDER, line, argv[1], { id: Number(id), number: Number(number), attempt: Number(attempt), sha });
  if (mode === 'history') return job.collect();
  if (mode === 'observe') return prepare(job);
  // Only these two commands write step outputs. Keep diagnostics on stderr.
  if (mode === 'evidence') {
    job.evidence().forEach((unseen, i) => { if (unseen) console.log('p' + i + '=yes'); });
    return;
  }
  const index = ORDER.indexOf(args[1]);
  if (mode === 'unseen') return job.witness(index);
  if (mode === 'read') return recheck(job, index);
  if (mode === 'failed-read') return job.failedRead();
  if (mode === 'submit') return submit(job, index);
  if (mode !== 'verify') throw new Error('Invalid release operation');
  job.finish();
  requireReady(line.map((pkg) => inspect(pkg, 'seen')));
  console.log(line.length + '/' + line.length + ' workspace versions confirmed on latest. Verify archives, provenance and a clean install separately.');
}

try {
  await main();
} catch {
  // Subprocess diagnostics may contain local configuration.
  console.error('Release stopped. Check the manual dispatch, attempt history, step order and package contents.');
  process.exit(1);
}
