// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import { join, sep } from 'node:path';

// Keep the caller's Git directory and index overrides out of both copies.
// Git only reads the source. All index writes go to new local clones.
const git = (cwd, args, input) => execFileSync('git', args, {
  cwd, input, maxBuffer: 16 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'],
  env: { GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' },
});

// The snapshot uses a clean Git configuration. Commands run in their
// normal setting. Compare what Git actually resolves in both settings,
// including a separate index that could share the same HEAD.
function requireLocalGit(root) {
  const identity = ['rev-parse', '--show-toplevel', '--absolute-git-dir', '--git-common-dir',
    '--git-path', 'index', '--git-path', 'objects', 'HEAD'];
  try {
    const actual = execFileSync('git', identity, { cwd: root, stdio: 'pipe' });
    if (git(root, identity).equals(actual)) return;
  } catch { /* an unresolved checkout cannot be compared */ }
  throw new Error('Ambiguous Git environment. Check the repository, working tree and index');
}

export function snapshot(root) {
  requireLocalGit(root);
  try {
    const head = git(root, ['rev-parse', '--verify', 'HEAD']);
    const entries = git(root, ['ls-files', '--stage', '-z']);
    const files = entries.toString().split('\0');
    files.pop();
    if (git(root, ['rev-parse', '--is-shallow-repository']).toString().trim() !== 'false' ||
        !files.length || files.some(s => !/^100(?:644|755) [a-f0-9]+ 0\t/.test(s)) ||
        git(root, ['ls-files', '-v', '-z']).toString().split('\0').some(s => s && !s.startsWith('H ')) ||
        git(root, ['ls-files', '--others', '--exclude-standard', '-z']).length)
      throw new Error();
    git(root, ['diff', '--quiet', '--no-ext-diff', '--no-textconv', '--']);
    return { id: createHash('sha256').update(head).update(entries).digest('hex'), entries };
  } catch {
    throw new Error('Expected full history, ordinary staged files and no unstaged or untracked inputs');
  }
}

export function requireSame(root, id) {
  if (snapshot(root).id !== id) throw new Error('The CI candidate changed');
}

// An install that needs a build step is outside this mode. Suppressing that
// step and then accepting a different installation would change the question.
export function checkInstall(root) {
  const read = path => JSON.parse(readFileSync(join(root, path), 'utf8'));
  const { packages } = read('package-lock.json');
  const { workspaces } = read('package.json');
  if (!packages?.[''] || Object.values(packages).some(p => p.hasInstallScript) ||
      !Array.isArray(workspaces) || workspaces.some(w => !/^packages\/[\w-]+$/.test(w)))
    throw new Error('Unsupported locked installation');
  const hooks = ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare',
    'postprepare', 'dependencies'];
  for (const dir of ['', ...workspaces]) {
    const { scripts } = read(join(dir, 'package.json'));
    if (!packages[dir] || hooks.some(h => Object.hasOwn(scripts ?? {}, h)) ||
        existsSync(join(root, dir, 'binding.gyp')))
      throw new Error('Installation requires the ordinary build path');
  }
}

// Only for the new disposable checkouts. Never enumerate ignored files in
// the caller's directory. Git cannot see a marker left under node_modules
// by an earlier command, or an installed dependency that changed in place.
export function installedInputs(root, candidate, expected) {
  const rows = candidate.entries.toString().split('\0').filter(Boolean);
  const tracked = new Set(rows.map(row => row.slice(row.indexOf('\t') + 1)));
  const boundary = realpathSync(root) + sep;
  const seen = new Map();
  const fail = () => { throw new Error('The prepared working copies differ or have changed'); };
  function visit(parent) {
    for (const leaf of readdirSync(join(root, parent))) {
      if (!parent && leaf === '.git') continue;
      const name = parent ? parent + '/' + leaf : leaf;
      if (tracked.has(name)) continue;
      if (expected && !expected.has(name)) fail();
      const path = join(root, name);
      const info = lstatSync(path);
      let value = String(info.mode);
      if (info.isDirectory()) visit(name);
      else if (!name.split('/').includes('node_modules')) fail();
      else if (info.isFile() && info.nlink === 1)
        value += ':' + createHash('sha256').update(readFileSync(path)).digest('hex');
      else if (info.isSymbolicLink() && realpathSync(path).startsWith(boundary))
        value += ':' + readlinkSync(path);
      else fail();
      if (expected && expected.get(name) !== value) fail();
      seen.set(name, value);
    }
  }
  visit('');
  if (expected && expected.size !== seen.size) fail();
  return seen;
}

export function materialize(source, dest, candidate) {
  try {
    // The local object store includes staged objects absent from HEAD.
    // Copy only the index entries. Never copy ignored working files.
    git(source, ['clone', '--local', '--shared', '--no-checkout', '--quiet', '--', source, dest]);
    git(dest, ['update-index', '-z', '--index-info'], candidate.entries);
    git(dest, ['checkout-index', '--all']);
    requireSame(dest, candidate.id);
    checkInstall(dest);
    execFileSync('npm', ['ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
      { cwd: dest, stdio: 'pipe' });
    requireSame(dest, candidate.id);
  } catch {
    throw new Error('Cannot reproduce the staged candidate and locked install offline');
  }
}
