#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// diarium — a task closes, the agent writes what it learned, the entry is sealed as a UST and chained into diarium/.
//
// The protocol library owns signing and verification. Diarium owns the
// DISCIPLINE the library cannot hold — prev taken from the head of the chain rather than the last filename, the entry
// verified before it is stored, the cap enforced, one closure one entry, and a refusal to extend a broken store. Those
// are exactly the invariants an agent re-deriving them each session gets wrong.
//
// Everything is relative to the directory you run it in, so the store lands next to your code and the tool itself can
// live in node_modules.
import * as P from 'ust-protocol';
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, appendFileSync, existsSync, mkdirSync, readdirSync, unlinkSync, writeSync } from 'node:fs';
import { execFileSync, execSync } from 'node:child_process';
import { additions, attribution, readObject, readText, textLimit, writeOptions } from './entry.mjs';

// STDOUT IS WRITTEN SYNCHRONOUSLY, EVERY COMMAND.
//
// `console.log` to a PIPE is asynchronous, and `process.exit()` — which this CLI calls at the end of every command
// — discards whatever has not drained. Below the pipe buffer nothing is lost, so the defect is invisible until the
// output crosses it. Measured 2026-08-13: `read --depth all --json` returned exactly 65536 bytes through a pipe and
// 65684 to a file, and the renderer's `JSON.parse` failed on a store whose only sin was growing. Nothing was wrong
// with the store, the chain or the command.
//
// The fix is not "make the big command careful": every command here writes then exits, so every one of them is the
// same defect waiting for its output to grow. A synchronous write to fd 1 cannot be truncated by a later exit, so
// the CLI writes that way once, centrally, and no future output has to remember. CLOSED 2026-08-13 — the pipe
// and the file now return the same 65684 bytes, and `diarium.md` renders from the store again.
console.log = (...a) => writeSync(1, a.map((x) => (typeof x === 'string' ? x : String(x))).join(' ') + '\n');
import { join } from 'node:path';

const CWD = process.cwd();
const STORE = join(CWD, 'diarium');
const PENDING = join(STORE, '.pending');
const RULES = join(STORE, 'rules.md');
const SETTINGS = join(STORE, 'settings.json');
const ENV = join(CWD, '.env');

const SETUP = 'Write your project rules in diarium/rules.md before sealing an entry. A cap is optional.';

const args = process.argv.slice(2);
const cmd = args[0];
const flag = (n, d) => { const i = args.indexOf('--' + n); return i > 0 && args[i + 1] ? args[i + 1] : d; };
const die = (m) => { console.error('✗ ' + m); process.exit(1); };
const checked = (fn) => { try { return fn(); } catch (e) { die(e.message); } };

// First run detects the trackers this repo actually has rather than asking you to describe them.
function detectSources() {
  const out = [];
  if (existsSync(join(CWD, '.beads'))) out.push({ type: 'bd', cwd: '.' });
  try {
    const url = execSync('git remote get-url origin', { cwd: CWD, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    const m = /[:/]([\w.-]+)\/([\w.-]+?)(?:\.git)?$/.exec(url);
    if (m) out.push({ type: 'github', repo: `${m[1]}/${m[2]}` });
  } catch { /* no remote: leave it out rather than guess */ }
  return out;
}

// The seed is generated at INIT, not lazily on the first entry: the developer must see the "gitignore this" warning
// while installing, not in the middle of writing. A leaked seed lets someone else write entries as you.
function ignored() {
  try { execSync('git check-ignore -q .env', { cwd: CWD, stdio: 'ignore' }); return true; } catch { return false; }
}

function ensure() {
  mkdirSync(PENDING, { recursive: true });
  if (!existsSync(RULES)) writeFileSync(RULES, '', { flag: 'wx' });
  const rules = checked(() => readText(RULES, 'diarium/rules.md'));
  if (!rules.trim() && cmd !== 'write') console.log('  · ' + SETUP);
  if (!existsSync(SETTINGS)) {
    const sources = detectSources();
    writeFileSync(SETTINGS, JSON.stringify({ sources, cursors: {} }, null, 2) + '\n');
    console.log(`  · created ${STORE.replace(CWD + '/', '')}/ with ${sources.length} detected tracker(s): ${sources.map((s) => s.type).join(', ') || 'none — add them to settings.json'}`);
  }
  key();
  if (!ignored()) console.log('  ! .env is NOT gitignored — add it now. The seed in there is the identity of this store;\n    anyone who has it can write entries as you, and every one of them will verify.');
  return rules;
}
const files = () => (existsSync(STORE) ? readdirSync(STORE).filter((f) => f.endsWith('.ust.json')).sort() : []);

// Order comes from the CHAIN, never from the filesystem: filenames are cosmetic and renaming every file must change
// nothing. Deriving order from `prev` also sees forks and orphans, which a filename sort never can.
function chain() {
  const docs = [], problems = [];
  // A damaged signature alone leaves the prev links intact. Check every file, including orphans.
  for (const f of files()) {
    const raw = readFileSync(join(STORE, f));
    const v = P.verifyJson(raw, { context: 'data' });
    if (v.result !== 'VALID:LIGHT') {
      problems.push(`${f}: seal does NOT verify — ${v.error || v.result}`);
      continue;
    }
    const d = JSON.parse(raw.toString('utf8'));
    const entry = d.state.data.entry;
    if (d.state.id.class !== 'observation' || entry?.kind !== 'captured' || typeof entry.value?.text !== 'string') {
      problems.push(`${f}: verified UST document has no captured diary observation`);
      continue;
    }
    docs.push({ f, d });
  }
  if (!docs.length) return { ordered: [], problems };
  const hashOf = (x) => P.contentHash(x.d);
  const prevOf = (x) => x.d.state.provenance?.prev;
  const byHash = new Map(docs.map((x) => [hashOf(x), x]));

  const genesis = docs.filter((x) => !prevOf(x));
  if (!genesis.length) problems.push('no genesis: every entry carries a prev, so the oldest one is missing');
  if (genesis.length > 1) problems.push(`${genesis.length} entries carry no prev — a stream has exactly one genesis: ${genesis.map((x) => x.f).join(', ')}`);

  const claimed = new Map();
  for (const x of docs) {
    const p = prevOf(x); if (!p) continue;
    if (!byHash.has(p)) problems.push(`${x.f}: prev ${p.slice(0, 20)}… resolves to no entry here — a gap, or the chain leaves this store`);
    claimed.set(p, (claimed.get(p) || []).concat(x.f));
  }
  for (const [p, fs2] of claimed) if (fs2.length > 1) problems.push(`FORK: ${fs2.length} entries claim the same prev ${p.slice(0, 20)}… — ${fs2.join(', ')}`);

  const heads = docs.filter((x) => !claimed.has(hashOf(x)));
  if (heads.length > 1) problems.push(`${heads.length} heads — nothing follows any of: ${heads.map((x) => x.f).join(', ')}`);

  const ordered = []; const seen = new Set();
  let cur = heads[0], guard = docs.length + 1;
  while (cur && guard-- > 0) {
    if (seen.has(cur.f)) { problems.push(`cycle detected at ${cur.f}`); break; }
    seen.add(cur.f); ordered.unshift(cur);
    const p = prevOf(cur); cur = p ? byHash.get(p) : null;
  }
  for (const x of docs) if (!seen.has(x.f)) problems.push(`${x.f}: unreachable from the head — an orphan the chain does not include`);
  return { ordered, problems };
}

function key() {
  const env = existsSync(ENV) ? readFileSync(ENV, 'utf8') : '';
  let m = env.match(/^DIARIUM_SEED=(\S+)/m);
  if (!m) {
    const seed = randomBytes(32).toString('base64url');
    appendFileSync(ENV, `${env.endsWith('\n') || !env ? '' : '\n'}DIARIUM_SEED=${seed}\n`);
    m = [null, seed];
    console.log('  · generated a signing key into .env — gitignore it. The seed is never printed, not even here.');
  }
  const seed = Buffer.from(m[1], 'base64url');
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const pub = createPublicKey(priv).export({ format: 'der', type: 'spki' }).slice(-32).toString('base64url');
  return { priv, pub, kid: P.keyId(pub) };
}

// A task reference is a PATH and paths go stale: rename or transfer the repo and the reference inside an already-sealed
// entry is unresolvable, unfixable because the seal is immutable. So the seal carries the readable ref AND the id that
// survives a rename. Where no global id exists that is RECORDED, never implied, and nothing is invented on failure.
function resolveTask(ref) {
  const m = /^(?:([\w.-]+)\/([\w.-]+))?#?(\d+)$/.exec(String(ref).trim());
  if (!m) return { ref, source: /^[A-Za-z][\w.-]*-[a-z0-9]+$/.test(ref) ? 'tracker-local' : 'raw' };
  let [, owner, repo, num] = m;
  if (!owner || !repo) {
    try {
      const url = execSync('git remote get-url origin', { cwd: CWD, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      const rm = /[:/]([\w.-]+)\/([\w.-]+?)(?:\.git)?$/.exec(url);
      if (rm) { owner = rm[1]; repo = rm[2]; }
    } catch { /* stay unqualified rather than guess */ }
  }
  if (!owner || !repo) return { ref, source: 'raw' };
  const qualified = `${owner}/${repo}#${num}`;
  try {
    const j = JSON.parse(execFileSync('gh', ['api', `repos/${owner}/${repo}/issues/${num}`, '--jq', '{id:(.id | tostring),node_id:.node_id}'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }));
    if (!/^[1-9]\d*$/.test(j.id) || typeof j.node_id !== 'string' || !j.node_id.trim()) throw new Error();
    return { ref: qualified, id: String(j.id), node_id: j.node_id, source: 'github' };
  } catch { return { ref: qualified, source: 'github-unresolved' }; }
}
const field = (s) => String(s).replace(/_/g, '-').replace(/[^\w.-]/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
const slug = (t) => { const m = /^(?:[\w.-]+\/)?([\w.-]+)#(\d+)$/.exec(t.ref); return m ? `${field(m[1])}_${field(m[2])}` : field(t.ref); };
const pendingPath = (ref) => join(PENDING, String(ref).replace(/[^\w.-]/g, '_') + '.json');

// Compare absolute instants. Date handles the zone, while the fractional digits stay
// outside Date's millisecond rounding. The signed value retains its original spelling.
function instant(at) {
  const m = typeof at === 'string'
    && /^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):\d\d:\d\d(?:\.(\d+))?(?:Z|[+-]\d\d:\d\d)$/.exec(at);
  if (!m) return;
  const utc = new Date(at.replace(/\.\d+/, ''));
  if (!Number.isFinite(utc.getTime()) || new Date(at.slice(0, 10)).toISOString().slice(0, 10) !== at.slice(0, 10)) return;
  return utc.toISOString().slice(0, 19) + '.' + (m[1] ?? '').replace(/0+$/, '');
}

// Two references can have the same filename. Never discharge or skip another task on that basis.
function pendingTask(ref) {
  const path = pendingPath(ref);
  if (!existsSync(path)) return;
  const pending = checked(() => readObject(path, 'pending task'));
  if (pending.ref !== ref) die('Pending task does not match the reference.');
  if (!instant(pending.at)) die('Pending task has no valid timestamp.');
  return pending;
}

// ── scan ─────────────────────────────────────────────────────────────────────────────────────────────────────────
// Every source answers ONE question — what closed after this cursor — so a new tracker is an adapter, not an
// integration. Polling is what makes the trigger real: measured on a live day, it caught every closure while a
// commit-keyword hook caught none, because the closures went through `gh issue close` and the commits said "Refs #90".
if (cmd === 'scan') {
  ensure();
  const cfg = checked(() => readObject(SETTINGS, 'settings.json'));
  cfg.cursors = cfg.cursors || {};
  let found = 0;
  for (const s of (cfg.sources || []).filter((x) => x.enabled !== false)) {
    const id = `${s.type}:${s.repo || s.cwd || '.'}`;
    const cold = !cfg.cursors[id];
    const since = cfg.cursors[id] || '1970-01-01T00:00:00Z';
    const cursor = instant(since);
    if (!cursor) die('Invalid tracker cursor in diarium/settings.json.');
    const baseline = new Date().toISOString();
    let rows = [];
    try {
      if (s.type === 'github') {
        rows = JSON.parse(execFileSync('gh', ['issue', 'list', '-R', s.repo, '--state', 'closed', '--limit', '100', '--json', 'number,closedAt,title'],
          { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }))
          .map((x) => ({ ref: `${s.repo}#${x.number}`, at: x.closedAt, title: x.title }));
      } else if (s.type === 'bd') {
        rows = JSON.parse(execFileSync('bd', ['list', '--status=closed', '--limit', '400', '--json'],
          { cwd: join(CWD, s.cwd || '.'), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }))
          .map((x) => ({ ref: x.id, at: x.closed_at, title: x.title }));
      } else { console.log(`  ? ${id}: unknown source type — skipped, never guessed`); continue; }
    } catch {
      console.log(`  ! ${id}: unreachable — cursor untouched. Check the tracker configuration and CLI access.`); continue;
    }

    for (const row of rows) row.when = instant(row.at);
    if (rows.some((r) => !r.when || typeof r.ref !== 'string' || !r.ref.trim())) {
      console.log(`  ! ${id}: incomplete tracker event — cursor untouched.`);
      continue;
    }
    rows = rows.filter((r) => r.when > cursor).sort((a, b) => a.when < b.when ? -1 : a.when > b.when ? 1 : 0);
    // A cold start sets a BASELINE, not a backlog. Asking an agent to write dozens of entries about work it does not
    // remember manufactures recollection, and a corpus of invented memories is worse than an empty one.
    if (cold) {
      cfg.cursors[id] = baseline;
      console.log(`  ${id}: BASELINE set — ${rows.length} historical closure(s) skipped (a memory you did not live is an invention, not a memory)`);
      continue;
    }
    for (const r of rows) {
      if (!pendingTask(r.ref)) {
        writeFileSync(pendingPath(r.ref), JSON.stringify({
          ref: r.ref, kind: 'done', title: r.title || '', at: r.at, tracker: s.type,
        }, null, 2) + '\n');
        found++;
      }
      cfg.cursors[id] = r.at;
    }
    console.log(`  ${id}: ${rows.length} closure(s) since ${since.slice(0, 16)}`);
  }
  writeFileSync(SETTINGS, JSON.stringify(cfg, null, 2) + '\n');
  console.log(found ? `\n  ${found} new obligation(s) — run: diarium status` : '\n  nothing new');
  process.exit(0);
}

if (cmd === 'closed') {
  const ref = args[1]; if (!ref) die('usage: diarium closed <ref> [--kind done|cancelled] [--title "..."]');
  ensure();
  if (pendingTask(ref)) { console.log(`· ${ref} already owes an entry`); process.exit(0); }
  writeFileSync(pendingPath(ref), JSON.stringify({ ref, kind: flag('kind', 'done'), title: flag('title', ''), at: new Date().toISOString() }, null, 2) + '\n');
  console.log(`· ${ref} closed — an entry is owed:  diarium write ${ref} <file>`);
  process.exit(0);
}

// ── status: the gate. A closure without an entry is the thing this catches, so it exits non-zero while any is owed.
if (cmd === 'status') {
  const rules = ensure();
  const limit = checked(() => textLimit(rules));
  const owed = readdirSync(PENDING).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(readFileSync(join(PENDING, f), 'utf8')));
  console.log(`  store: ${files().length} entries  ·  cap ${Number.isFinite(limit) ? limit : 'none'}  ·  diarium/`);
  if (!owed.length) { console.log('  ✓ no closure is waiting for an entry'); process.exit(0); }
  console.log(`  ✗ ${owed.length} closure(s) owe an entry:`);
  for (const o of owed.sort((a, b) => a.at.localeCompare(b.at))) console.log(`    ${String(o.ref).padEnd(16)} ${o.kind.padEnd(9)} ${o.at.slice(0, 16)}  ${(o.title || '').slice(0, 60)}`);
  process.exit(1);
}

if (cmd === 'write') {
  const ref = args[1], bodyPath = args[2];
  if (!ref?.trim() || !bodyPath || !existsSync(bodyPath)) die('usage: diarium write <task-ref> <file> [--meta file.json] [--model M] [--role R] [--agent-name N] [--nothing-learned]');
  const rules = ensure();
  if (!rules.trim()) die(SETUP);
  const body = checked(() => readText(bodyPath, 'entry file')).trim();
  if (!body) die('empty entry');
  const limit = checked(() => textLimit(rules));
  if (body.length > limit) die(`entry is ${body.length} UTF-16 code units — the cap declared in diarium/rules.md is ${limit}.`);
  const { meta, nothing } = checked(() => writeOptions(args.slice(3)));
  const cfg = checked(() => readObject(SETTINGS, 'settings.json'));
  const extra = checked(() => additions(meta, cfg.fields));
  const task = resolveTask(ref);
  // Only a tracker scan supplies a closure timestamp. A manual or legacy pending file can
  // tell us when someone reported the task. The signing time is always state.time.generated_at.
  const pending = pendingTask(ref);
  if (pending) {
    if (pending.tracker === 'bd' || pending.tracker === 'github') {
      task.closed_at = pending.at;
      task.closed_via = pending.tracker;
    } else task.reported_at = pending.at;
  }

  const { ordered, problems } = chain();
  if (problems.length) { console.error('✗ refusing to extend a broken store — fix it first:'); for (const p of problems) console.error('   • ' + p); process.exit(1); }
  const prev = ordered.length ? P.contentHash(ordered[ordered.length - 1].d) : undefined;

  const { priv, pub, kid } = key();
  const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const ust_id = `ust:${now.slice(0, 4)}${now.slice(5, 7)}${now.slice(8, 10)}.${now.slice(11, 13)}${now.slice(14, 16)}${now.slice(17, 19)}`;
  const entry = { text: body, task };
  if (nothing) entry.learned = 'none';
  let doc;
  try {
    const state = P.buildState({ domain_shard: kid, ust_id, key_id: kid, class: 'observation' },
      { generated_at: now, valid_from: now, valid_to: now },
      { entry: { kind: 'captured', value: entry }, ...extra }, prev ? { prev } : undefined);
    doc = P.seal(state, priv, pub);
  } catch (e) {
    die(e.code === 'E-BOUNDS' ? 'Entry exceeds UST capacity.' : 'Cannot seal entry. Check UST names, NFC text and string leaves.');
  }
  // The protocol checks its reserved names and bounds. Check exactly the bytes to be stored.
  const serialized = JSON.stringify(doc) + '\n';
  const v = P.verifyJson(serialized, { context: 'data' });
  if (v.result !== 'VALID:LIGHT') die(`Entry rejected by UST (${v.error || v.result}). Check partition names and values.`);

  // Underscore separates fields, hyphen lives inside them: repo names carry hyphens, and a separator that can also
  // appear in the data is not a separator. No `ust:` prefix — a colon cannot be checked out on Windows. The name
  // carries no meaning; order is the chain's and identity is the content_hash.
  const name = `${ust_id.slice(4)}_${slug(task)}_${P.contentHash(doc).slice(7, 15)}.ust.json`;
  writeFileSync(join(STORE, name), serialized, { flag: 'wx' });
  if (pending) unlinkSync(pendingPath(ref));
  console.log('✓ entry sealed + stored');
  console.log('  file        :', name);
  if (nothing) console.log('  learned     : none (recorded as such, and countable)');
  console.log('  task        :', task.ref, `(${task.source}${task.id ? ', id ' + task.id : ''})`);
  console.log('  content_hash:', P.contentHash(doc));
  console.log('  prev        :', prev || '(genesis)');
  process.exit(0);
}

// Both human views label declarations separately from the verified signing key. The machine view
// remains the original ordered documents, including every application-defined partition.
function details(d, markdown = false) {
  const { entry, author, ...other } = d.state.data;
  const lines = attribution(d, markdown);
  const task = entry?.value?.task;
  lines.push('Recorded · ' + d.state.time.generated_at);
  if (task?.closed_at) lines.push('Closure · ' + (task.closed_via ?? 'source unspecified') + ' · ' + task.closed_at);
  if (task?.reported_at) lines.push('Reported · ' + task.reported_at);
  if (Object.keys(other).length) {
    lines.push('Additional recorded data (references are unverified)');
    lines.push(JSON.stringify(other, null, 2).split('\n').map((l) => '    ' + l).join('\n'));
  }
  return lines.join(markdown ? '\n\n' : '\n');
}

if (cmd === 'read') {
  const rawDepth = flag('depth', '3');
  const { ordered, problems } = chain();
  const depth = rawDepth === 'all' ? ordered.length : Number(rawDepth);
  if (problems.length) die('refusing to emit an order derived from a broken store:\n' + problems.join('\n'));
  if (args.includes('--json')) {
    console.log(JSON.stringify(ordered.slice(-depth).map((x) => x.d)));
    process.exit(0);
  }
  if (!ordered.length) { console.log('  (no entries yet)'); process.exit(0); }
  console.log(`  walking back ${depth} hop(s) from the head of ${ordered.length} entries\n`);
  for (const { d } of ordered.slice(-depth).reverse()) {
    const st = d.state, v = st.data.entry?.value ?? {};
    console.log(`  ── ${st.id.ust_id}  ·  task ${v.task?.ref ?? v.task ?? '?'}${v.learned === 'none' ? '  ·  learned: none' : ''}`);
    console.log(details(d));
    console.log('  ' + String(v.text ?? '').split('\n').join('\n  ') + '\n');
  }
  process.exit(0);
}

if (cmd === 'verify') {
  const { ordered, problems } = chain();
  const count = files().length;
  if (!count) { console.log('  (no entries yet)'); process.exit(0); }
  if (problems.length) {
    console.error(`✗ verify FAILED (${ordered.length} in chain, ${count} file(s) present):`);
    for (const x of problems) console.error('   • ' + x);
    process.exit(1);
  }
  console.log(`✓ ${ordered.length} entries: every seal verifies, one genesis, one head, no fork, no orphan (order from the chain — filenames are cosmetic)`);
  process.exit(0);
}

if (cmd === 'render') {
  const { ordered, problems } = chain();
  if (problems.length) die('refusing to render a broken store:\n' + problems.join('\n'));
  for (const { d } of ordered) {
    const v = d.state.data.entry?.value ?? {};
    const ref = v.task?.ref ?? (typeof v.task === 'string' ? v.task : undefined);
    const task = ref ? `\n\n    Task: ${ref}` : '';
    console.log(`${v.text}\n\n${details(d, true)}${task}\n\n---\n`);
  }
  process.exit(0);
}

console.log(`diarium — a task closes, you write what you learned, it is sealed and chained

  diarium scan                      what closed since last time (first run sets a baseline)
  diarium status                    closures owing an entry (exit 1 while any is owed)
  diarium closed <ref>              manually report a closure [--title "..."]
  diarium write <ref> <file>        seal + chain + store   [--nothing-learned]
                                    [--model M] [--role R] [--agent-name N] [--meta file.json]
  diarium read [--depth N|all]      walk back from the head [--json for ordered documents]
  diarium verify                    every seal, one genesis, one head, no fork, no orphan
  diarium render                    markdown to stdout, derived, never stored

The store is ./diarium/. Supply rules.md before writing. Configure optional fields in settings.json.`);
