// SPDX-License-Identifier: Apache-2.0
// Read-only npm observations for the two release gates. Never run package code.
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve, isAbsolute } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { publication } from './policy.mjs';

const options = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000 };
const registry = '--registry=https://registry.npmjs.org/';
const versionString = (v) => typeof v === 'string' && /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(v);

function view(record, spec, ...fields) {
  const r = spawnSync('npm', ['view', spec, ...fields, '--json', registry, '--prefer-online'], options);
  // Diagnostics can include local configuration. Only the structured error code is evidence.
  // S21. Preserve the presence of a reply even when parsing or validation
  // fails. The journal needs the outcome alone.
  const interrupted = r.error || r.signal || r.status === null;
  let value;
  if (!interrupted) {
    try { value = JSON.parse(r.stdout); } catch { /* classified below */ }
  }
  if (r.status !== 0 || interrupted) {
    const code = value?.error?.code;
    const isolated = typeof code === 'string' && code.length > 0 && Object.keys(value).length === 1;
    if (isolated && code === 'E404') {
      record('missing');
      return null;
    }
    record(isolated || !r.stdout?.trim() ? 'unavailable' : 'reply');
    throw new Error(interrupted ? 'npm view did not complete' : 'npm view failed without a confirmed absence');
  }
  record('reply');
  if (value === undefined || value === null) throw new Error('npm view returned invalid JSON');
  return value;
}

export function observe({ name, version }, record = () => {}) {
  if (typeof name !== 'string' || !/^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/.test(name) || !versionString(version))
    throw new Error('Invalid workspace name or version');
  const exact = view(record, name + '@' + version, 'version');
  const catalog = view(record, name, 'versions', 'dist-tags');
  // Reserve null for a confirmed package E404. A successful response with a
  // missing or null versions field does not establish catalogue absence.
  if (catalog !== null && !Array.isArray(catalog?.versions)) throw new Error('Missing version list');
  const versions = catalog === null ? null : catalog.versions;
  const state = publication({ version, exact, versions });
  if (state === 'unknown') throw new Error('Inconsistent version metadata');
  if (state === 'first') return { state, tags: {} };
  const tags = catalog['dist-tags'];
  if (!versions.every(versionString) || !tags || typeof tags !== 'object' || Array.isArray(tags)
      || !Object.hasOwn(tags, 'latest') || !Object.values(tags).every((v) => versions.includes(v)))
    throw new Error('Incomplete versions or dist-tags');
  return { state, tags };
}

export async function inspectArchive(name, version, inspect) {
  const temp = mkdtempSync(join(tmpdir(), 'ust-package-'));
  const opts = { ...options, cwd: temp };
  try {
    // Metadata can arrive before the tarball. Retry propagation delays, never a bad comparison.
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        execFileSync('npm', ['pack', name + '@' + version, '--silent', '--ignore-scripts', registry], opts);
        break;
      } catch {
        if (attempt === 3) throw new Error('Published archive unavailable after three attempts');
        await wait(10_000);
      }
    }
    const files = readdirSync(temp).filter((f) => f.endsWith('.tgz'));
    if (files.length !== 1) throw new Error('Expected one npm archive');
    try { execFileSync('tar', ['-xzf', './' + files[0]], opts); }
    catch { throw new Error('Unreadable npm archive'); }
    const dir = join(temp, 'package');
    const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
    if (manifest.name !== name || manifest.version !== version) throw new Error('Archive identity mismatch');
    return inspect(dir, manifest);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

function entry(dir, path) {
  const file = resolve(dir, path);
  const rel = relative(dir, file);
  if (isAbsolute(rel) || rel.startsWith('..') || !lstatSync(file).isFile()) throw new Error('Invalid entry file');
  return readFileSync(file);
}

function walk(dir, base = '') {
  return readdirSync(dir, { withFileTypes: true }).flatMap((f) => {
    const rel = join(base, f.name);
    if (f.isDirectory()) return walk(join(dir, f.name), rel);
    if (!f.isFile()) throw new Error('Unsupported archive entry');
    return [rel];
  });
}

// S20 takes the file list from the checked tarball. The submitter can
// only pass that archive, so a new workspace file cannot join it later.
export const contentId = bytes => createHash('sha512').update(bytes).digest('hex');
export function packageFiles(dir, paths = walk(dir)) {
  return Object.fromEntries(paths.map(path => [path, contentId(entry(dir, path))]));
}

// S1 applies both to versions present at preflight and to those that arrive
// between the first observation and the next submission.
export function publishedDifferences(pkg, cwd) {
  return inspectArchive(pkg.name, pkg.version, (dir) => walk(dir).filter((file) => {
    try { return !entry(dir, file).equals(entry(cwd, file)); }
    catch { return true; }
  }));
}

// Read each side's own manifest. A command can move between paths without changing its name.
export function surface(dir, pkg) {
  const bin = typeof pkg.bin === 'string' ? { [pkg.name.split('/').pop()]: pkg.bin } : pkg.bin ?? {};
  if (typeof bin !== 'object' || Array.isArray(bin)) throw new Error('Invalid bin mapping');
  const commands = Object.fromEntries(Object.entries(bin).map(([name, path]) => [name, entry(dir, path)]));
  const root = pkg.exports?.['.'] ?? pkg.exports;
  const main = pkg.main ?? (typeof root === 'string' ? root : root?.import ?? root?.default)
    ?? (root || !Object.keys(commands).length ? 'index.mjs' : null);
  const declarations = /^\s*export\s+(?:const|let|var|(?:async\s+)?function|class)\s+([\w$]+)/gm;
  const names = main === null ? null : [...entry(dir, main).toString('utf8').matchAll(declarations)].map((m) => m[1]);
  return { version: pkg.version, exports: names, commands };
}
