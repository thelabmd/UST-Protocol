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
import { observe } from './release-checks/registry.mjs';
import { PARTIAL_RELEASE, publishAction } from './release-checks/policy.mjs';

const args = process.argv.slice(2);
const mode = publishAction({ args });
if (mode === 'reject') {
  console.error('Usage: node tools/publish-line.mjs [--dry-run]. No commands ran.');
  process.exit(1);
}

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
function checkPackage({ cwd, name, version }) {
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
    console.log('   ' + files.length + ' files');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function inspect(pkg) {
  try {
    const observation = observe(pkg);
    const action = publishAction({ args, version: pkg.version, observation });
    return { pkg, action, latest: observation.tags.latest };
  } catch {
    return { pkg, action: 'reject' };
  }
}

// A stale tag is a measured partial release. Missing evidence and a rollback
// attempt are hard failures, including when another package is merely lagging.
function requireReady(observations, allowMissing = false) {
  let partial = false, blocked = false;
  for (const { pkg, action, latest } of observations) {
    if (action === 'skip' || (allowMissing && action === 'publish')) continue;
    if (action === 'lagging') partial = true;
    else blocked = true;
    console.error(`   ${pkg.name}@${pkg.version} not confirmed on latest (observed ${latest ?? 'unknown'}). Check the registry before retrying.`);
  }
  if (blocked || partial) process.exit(blocked ? 1 : PARTIAL_RELEASE);
}

const dry = mode === 'pack';
if (!dry) requireReady(line.map(inspect), true);
for (const pkg of line) {
  const { cwd, name, version } = pkg;
  console.log(`\n── ${name}@${version}`);
  if (!dry) {
    // Recheck each target in order. A previous attempt may have completed
    // while the rest of the line was being observed.
    const current = inspect(pkg);
    requireReady([current], true);
    if (current.action === 'skip') {
      console.log('   Already available on latest, skipping');
      continue;
    }
  }

  try {
    checkPackage(pkg);
  } catch {
    console.error(`   Cannot verify the packed contents of ${name}@${version}. Stopping before publication.`);
    process.exit(1);
  }
  if (dry) continue;

  execFileSync('npm', ['publish', '--tag', 'latest'], { cwd, stdio: 'inherit' });

  // Give the registry time to serve the new version and tag. Only reads repeat.
  let seen = inspect(pkg);
  for (const seconds of [2, 4, 8, 15]) {
    if (seen.action !== 'publish' && seen.action !== 'lagging') break;
    execFileSync('sleep', [String(seconds)]);
    seen = inspect(pkg);
  }
  requireReady([seen]);
  console.log(`   Published and read back ${name}@${version} on latest`);
}

if (dry) {
  console.log('\nDry run complete. No versions were published.');
} else {
  requireReady(line.map(inspect));
  console.log(`\n${line.length}/${line.length} target versions confirmed on latest. Verify archives, provenance and a clean install separately.`);
}
