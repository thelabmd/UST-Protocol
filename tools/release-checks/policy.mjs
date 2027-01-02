// SPDX-License-Identifier: Apache-2.0
// Pure decisions shared by the checks and the release runner. See MODEL.md and SPEC.md.
import { isDeepStrictEqual } from 'node:util';

// null means an explicit E404. Missing, malformed and contradictory observations are unknown.
export function publication({ version, exact, versions }) {
  if (exact === null && versions === null) return 'first';
  if (!Array.isArray(versions) || !versions.length) return 'unknown';
  if (exact === version && versions.includes(version)) return 'published';
  if (exact === null && !versions.includes(version)) return 'pending';
  return 'unknown';
}

// All current UST workspaces use ordinary versions or rc.N candidates. Reject a new
// scheme until we can order it correctly. In particular 0.10.0 follows 0.9.9.
function parts(v) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$/.exec(v);
  if (!match) throw new Error('Unsupported workspace or latest version');
  return match.slice(1).map((part) => part === undefined ? Infinity : Number(part));
}

export function versionOrder(a, b) {
  const left = parts(a), right = parts(b);
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return left[i] > right[i] ? 1 : -1;
  }
  return 0;
}

export function compareSurface({ current, latest, unpublished }) {
  const published = new Set(latest.exports ?? []);
  const addedExports = (current.exports ?? []).filter((name) => !published.has(name));
  const names = Object.keys(current.commands);
  const addedCommands = names.filter((name) => !Object.hasOwn(latest.commands, name));
  const changedCommands = names.filter((name) => Object.hasOwn(latest.commands, name)
    && !isDeepStrictEqual(current.commands[name], latest.commands[name]));
  const ahead = versionOrder(current.version, latest.version) > 0;
  const difference = addedExports.length + addedCommands.length;
  const result = !difference ? 'measured' : unpublished && ahead ? 'held' : 'gap';
  return { result, addedExports, addedCommands, changedCommands };
}

export function versionRecorded({ name, version, changelog }) {
  const compact = version.replace(/^1\.0\.0-(rc\.\d+)$/, '$1');
  const short = name.replace(/^@ust-protocol\//, '').replace(/^ust-/, '');
  const labels = new Set([short, name].flatMap((n) => [n + ' ' + compact, n + ' ' + version, n + '@' + version]));
  const coordinate = '\x60' + name + '@' + version + '\x60';
  for (const section of changelog.split(/^## /m).slice(1)) {
    if (!/^rc\.\d+ line(?: — unpublished)?[ \t]*(?:\r?\n|$)/.test(section)) continue;
    if (name === 'ust-protocol') {
      if (section.startsWith(compact + ' line')) return true;
      continue;
    }
    for (const [, cell, body] of section.matchAll(/^\| ([^|\r\n]+) \| \d+ \| (.*)$/gm)) {
      if (body.includes(coordinate)) return true;
      const fields = cell.split(/<br\s*\/?>| · /i);
      if (fields.some((s) => labels.has(s.trim().replace(/^\*\*(.*)\*\*$/, '$1')))) return true;
    }
  }
  return false;
}

// An ordinary nonzero exit, a signal or a similar-looking step never permits recovery.
export const PARTIAL_RELEASE = 75;
export function canResume({ resume, command, status }) {
  return resume === true && status === PARTIAL_RELEASE &&
    (command === 'node tools/npm-drift-check.mjs' || command === 'npm run test:version-truth');
}

const repo = 'thelabmd/UST-Protocol';
const issueURL = 'https://github.com/' + repo + '/issues/';

// Coordinates are sets. Reject duplicates before comparing them, including in the report.
function coordinates(text) {
  const items = text?.split(' · ') ?? [];
  if (!items.length || new Set(items).size !== items.length ||
      !items.every((s) => /^`(?:@[a-z0-9.-]+\/)?[a-z0-9._-]+@\d+\.\d+\.\d+(?:-rc\.\d+)?`$/.test(s))) return null;
  return items.map((s) => s.slice(1, -1)).sort();
}

function reviewCondition(text) {
  if (/^after \S+(?: \S+)+$/.test(text)) return true;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) return false;
  const date = new Date(text);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === text;
}

// A numbered work row or an older release can never supply the current line's decision.
export function deliveryRecord({ changelog, version }) {
  const line = /^1\.0\.0-(rc\.\d+)$/.exec(version)?.[1];
  if (!line) return null;
  const sections = changelog.replace(/[ \t]*\r?\n/g, '\n').split(/^## /m);
  const matches = sections.filter((s) => s.startsWith(line + ' line\n') || s.startsWith(line + ' line — unpublished\n'));
  if (matches.length !== 1 || sections.some((s) => s !== matches[0] && /^\*\*Delivery\*\* (pending|deferred) /m.test(s))) return null;
  const section = matches[0];
  const entries = [...section.matchAll(/^\*\*Delivery\*\*/gm)];
  if (entries.length !== 1) return null;
  const [header, list, ...details] = section.slice(entries[0].index).trimEnd().split('\n\n', 1)[0].split('\n');
  const match = /^\*\*Delivery\*\* (pending|deferred|verified) · \[#([1-9]\d*)\]\(([^)#]+)(?:#issuecomment-([1-9]\d*))?\)$/.exec(header);
  if (!match || match[3] !== issueURL + match[2]) return null;
  const [, status, issue, , comment] = match;
  const targets = coordinates(/^- \*\*Targets\*\* (.+)$/.exec(list)?.[1]);
  if (!targets) return null;
  const record = { status, issue, comment: comment ?? null, targets };
  if (status === 'verified') return comment && !details.length ? record : null;
  if (!details.length && status === 'pending') return record;
  const review = /^- \*\*Review\*\* (.+)$/.exec(details[2])?.[1];
  if (details.length !== 3 || !/^- \*\*Impact\*\* \S/.test(details[0]) ||
      !/^- \*\*Reason\*\* \S/.test(details[1]) || !reviewCondition(review)) return null;
  return { ...record, review };
}

// Keep only the public result sets from the linked comment. Never store the body.
export function deliveryReport(record, response) {
  const { issue, comment } = record;
  if (response?.html_url !== issueURL + issue + '#issuecomment-' + comment ||
      response.user?.login !== 'thelabmd' || typeof response.body !== 'string') return null;
  const lines = response.body.split(/\r?\n/);
  function result(label) {
    const matches = lines.filter((s) => s.startsWith(label));
    return matches.length === 1 ? coordinates(matches[0].slice(label.length)) : null;
  }
  const provenance = result('**npm provenance verified** ');
  const install = result('**Clean install verified** ');
  return provenance && install ? { issue, comment, provenance, install } : null;
}

// The caller supplies one observation per workspace, after archive and deprecation checks.
export function deliveryState({ record, packages, tracker }) {
  if (!record?.targets?.length || !['pending', 'deferred', 'verified'].includes(record.status)) return 'invalid-record';
  const all = Object.keys(packages).sort();
  const { targets, status, issue, comment } = record;
  if (targets.some((id) => !Object.hasOwn(packages, id)) ||
      all.some((id) => packages[id] === 'pending' && !targets.includes(id))) return 'untracked-version';
  if (all.some((id) => !['current', 'pending', 'lagging'].includes(packages[id]))) return 'unknown';
  if (tracker?.repo !== repo) return 'unknown-tracker';
  const complete = all.every((id) => packages[id] === 'current');
  if (status === 'verified') {
    const report = tracker.delivery;
    if (!complete || report?.issue !== issue || report.comment !== comment ||
        !isDeepStrictEqual(report.provenance, targets) || !isDeepStrictEqual(report.install, all)) return 'unverified';
    return 'verified';
  }
  if (tracker.issues?.[issue]?.state !== 'OPEN') return 'issue-not-open';
  if (complete) return 'awaiting-evidence';
  if (targets.some((id) => packages[id] !== 'pending') || all.some((id) => packages[id] === 'lagging')) return 'partial';
  return status;
}

// S7. Enumerate the names a workspace can depend on independently of either record.
// In particular, a lock-only requirement must survive the projection.
export function siblingRangeDrift({ names, manifest, entry }) {
  const drift = [];
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const declared = manifest[field] ?? {}, recorded = entry[field] ?? {};
    for (const name of names) {
      const a = Object.hasOwn(declared, name), b = Object.hasOwn(recorded, name);
      if (!a && !b) continue;
      if (a && b && typeof declared[name] === 'string' && declared[name] === recorded[name]) continue;
      drift.push({ field, name, kind: !a ? 'extra' : !b ? 'missing' : 'stale' });
    }
  }
  return drift;
}

// S8. Parse the complete argument list before consulting the registry. A write
// requires an observation from S1, including on a retry of the same line.
export function publishAction({ args, order: directories, version, observation }) {
  if (!Array.isArray(args)) return 'reject';
  if (args.length === 1 && args[0] === '--dry-run') return 'pack';
  if (args.length === 1 && args[0] === '--history') return 'history';
  if (args.length === 1 && args[0] === '--verify') return 'verify';
  if (args.length === 1 && args[0] === '--evidence') return 'evidence';
  if (args.length === 1 && args[0] === '--failed-read') return 'failed-read';
  if (args.length === 2 && ['--unseen', '--read', '--submit'].includes(args[0]) &&
      Array.isArray(directories) && directories.includes(args[1])) return args[0].slice(2);
  if (args.length) return 'reject';
  if (observation === undefined) return 'observe';
  if (observation?.state === 'first') return 'publish';
  const latest = observation?.tags?.latest;
  if (!latest || !['published', 'pending'].includes(observation.state)) return 'reject';
  const order = versionOrder(version, latest);
  if (observation.state === 'pending') return order > 0 ? 'publish' : 'reject';
  return order === 0 ? 'skip' : order > 0 ? 'lagging' : 'reject';
}

// S9. A number measured in a checkout only applies to that checkout. Check the
// source selected by each instruction independently of the measured numbers.
export function reviewCommand({ source, command, names, binary }) {
  switch (source) {
    case 'checkout':
      return command === `git clone https://github.com/${repo}.git\ncd ${repo.split('/')[1]}\ngit rev-parse HEAD\nnpm ci`;
    case 'tests':
      return command === 'npm test\nnpm run test:docs-parity\nnpm run test:mcp-live\nnode tools/audit-claims-gate.mjs';
    case 'archives':
      return Array.isArray(names) && names.length === 3 && new Set(names).size === 3 &&
        names.every((n) => typeof n === 'string' && n.length > 0) &&
        command === 'npm pack --ignore-scripts --json ' + names.map((n) => n + '@latest').join(' ');
    case 'stdio':
      return typeof binary === 'string' && binary.length > 0 && command === 'node ' + binary;
    default:
      return false;
  }
}

// S10. Check the package argument before resolving a mutable registry tag.
export function readerSelector({ name, arg }) {
  return typeof name === 'string' && name.length > 0 && (arg === name || arg === name + '@latest');
}

// S11. A correct-looking page and a wrong implementation can agree with each other.
export function exampleResult({ status, output, printed, expected }) {
  return status === 0 && typeof expected === 'string' && expected.length > 0 &&
    output === printed && printed === expected;
}

// S12. The vectors use UTF-8 strings. The generators pass Git and working bytes directly.
export function submittedArtwork({ expected, indexed, working }) {
  const bytes = value => typeof value === 'string' ? Buffer.from(value) : Buffer.isBuffer(value) ? value : null;
  const target = bytes(expected);
  return !!target?.length && bytes(indexed)?.equals(target) === true && bytes(working)?.equals(target) === true;
}

// S13. Compare the bindings, including cardinality. A duplicate cannot stand in for a missing pair.
export function verdictCoverage({ expected, observed }) {
  if (!Array.isArray(expected) || !expected.length ||
      !Array.isArray(observed) || observed.length !== expected.length) return false;
  const triple = row => Array.isArray(row) && row.length === 3 &&
    row.every(value => typeof value === 'string' && /^[a-z-]+$/i.test(value));
  if (!expected.every(triple) || !observed.every(triple)) return false;
  const pairs = new Map();
  for (const [identity, time, tier] of expected) {
    const key = identity + '/' + time;
    if (pairs.has(key)) return false;
    pairs.set(key, tier);
  }
  for (const [identity, time, tier] of observed) {
    const key = identity + '/' + time;
    if (!pairs.has(key) || pairs.get(key) !== tier) return false;
    pairs.delete(key);
  }
  return pairs.size === 0;
}

// S14. An earlier link is invisible to a reader arriving from the outline.
export function guideAtEntry({ starts, uses, links, targets }) {
  return targets === 1 && starts.length > 0 && starts.every(start => {
    const first = uses.find(at => at >= start);
    return first !== undefined && links.some(at => at >= start && at <= first);
  });
}

// S15. Facts established by every pair. A specific observation can have more evidence.
export function commonEvidence({ pairs }) {
  if (!Array.isArray(pairs) || !pairs.length) return null;
  const facts = ['signature'];
  if (pairs.every(([i]) => i === 'corroborated' || i === 'authoritative')) facts.push('name binding');
  if (pairs.every(([i]) => i === 'authoritative')) facts.push('authority');
  if (pairs.every(([, t]) => t === 'anchored')) facts.push('time anchor');
  return facts;
}

// S16. "publish" from S8 means the registry did not see the coordinate.
// A write also requires a history in which this version has never been tried.
export function submissionAction({ action, evidence }) {
  if (!['fresh', 'attempted', 'acknowledged', 'seen'].includes(evidence)) return 'reject';
  if (action === 'publish') return evidence === 'fresh' ? 'publish' : 'wait';
  return action === 'skip' || action === 'lagging' ? action : 'reject';
}

// S17. A skipped step can have both timestamps. Only its conclusion rules out
// an attempt. A failed step can have reached npm before its runner stopped.
export function submissionSteps({ order, steps }) {
  if (!Array.isArray(order) || !order.length || new Set(order).size !== order.length ||
      !Array.isArray(steps) || steps.length !== order.length) return null;
  const attempted = [];
  for (const [i, step] of steps.entries()) {
    if (!step || step.name !== 'Submit ' + order[i] || step.status !== 'completed') return null;
    if (step.conclusion === 'skipped') continue;
    if (!['success', 'failure', 'cancelled', 'timed_out'].includes(step.conclusion)) return null;
    attempted.push(order[i]);
  }
  return attempted;
}

// S18. A registry answer can rule out a first submission. Only the complete
// delivery decision and both checks can establish the initial permission.
export function releaseScope({ inventory, record, admitted, delivery, comparison, tracker, seen, attempted }) {
  if (!isDeepStrictEqual(record, admitted)) return null;
  if (!Array.isArray(inventory) || !inventory.length || new Set(inventory).size !== inventory.length ||
      !Array.isArray(seen) || !Array.isArray(attempted) ||
      !Array.isArray(record?.targets) || new Set(record.targets).size !== record.targets.length) return null;
  const keys = inventory.slice().sort();
  for (const rows of [delivery, comparison]) {
    if (!rows || !isDeepStrictEqual(Object.keys(rows).sort(), keys) ||
        keys.some(id => !['current', 'lagging', 'pending'].includes(rows[id]))) return null;
  }
  const state = deliveryState({ record, packages: delivery, tracker });
  if (!['pending', 'partial', 'awaiting-evidence', 'verified', 'deferred'].includes(state)) return null;
  return inventory.map(id => {
    if (attempted.includes(id)) return 'attempted';
    if (record.status !== 'pending' || !record.targets.includes(id) || seen.includes(id) ||
        delivery[id] !== 'pending' || comparison[id] !== 'pending') return 'seen';
    return 'fresh';
  });
}

// S19. One coordinate in one completed job. Only a positive witness can
// preserve eligibility across a lost runner. S17 independently counts sends.
export function retainedEvidence({ history, plan, evidence, unseen, read, submit, failedRead }) {
  const valid = ['success', 'failure', 'cancelled', 'timed_out', 'skipped'];
  const phases = [plan, evidence, unseen, read, submit];
  if (![history, ...phases, failedRead].every(s => valid.includes(s))) return null;
  if (history !== 'success') {
    return [...phases, failedRead].every(s => s === 'skipped') ? 'unseen' : null;
  }
  if (evidence !== 'success' && unseen !== 'skipped') return null;
  if ((plan !== 'success' || evidence !== 'success') && read !== 'skipped') return null;
  if (submit !== 'skipped') {
    return read === 'success' && unseen === 'success' ? 'attempted' : null;
  }
  if (unseen !== 'success') return 'seen';
  if (read === 'skipped' || (read === 'failure' && failedRead === 'success')) return 'unseen';
  return 'seen';
}

// S20. Inputs are content identifiers. A matching manifest cannot stand in
// for the other files, and a matching checkout cannot bless a different tar.
export function payloadMatches({ archive, stored, files, checkout }) {
  if (typeof archive !== 'string' || !archive || stored !== archive || !files || !checkout ||
      Array.isArray(files) || Array.isArray(checkout) || !Object.hasOwn(files, 'package.json')) return false;
  return Object.entries(files).every(([name, id]) => typeof id === 'string' && id.length > 0 &&
    Object.hasOwn(checkout, name) && checkout[name] === id);
}

// S21. On a failed lookup only these complete traces preserve proof that
// the runner received no registry data about the target.
export function failedObservation({ trace }) {
  return isDeepStrictEqual(trace, ['unavailable']) ||
    isDeepStrictEqual(trace, ['missing', 'unavailable']) ? 'unavailable' : 'conflict';
}

// S25. The ordinary reporter and the optional join require the same
// completed plan. Neither a count nor a process exit establishes it.
export const releaseSuite = 'UST release controls';
export function completedPlan({ expected, report }) {
  if (report?.suite !== releaseSuite || report.roots !== 1) return false;
  if (!Array.isArray(expected) || !expected.length ||
      new Set(expected).size !== expected.length ||
      report?.plan !== expected.length || !Array.isArray(report.passed) ||
      report.passed.length !== expected.length) return false;
  for (const [i, name] of expected.entries()) {
    if (typeof name !== 'string' || !name.trim() || report.passed[i] !== name) return false;
  }
  return true;
}

export const releaseTestCommand =
  'node --test --test-reporter=./tools/release-checks/required.mjs tools/release-checks/suite.mjs';

// S26. Recognize one reviewed route, never an arbitrary mention of the
// test file. Its static import must precede any other statement.
export function releaseRoute({ commands, entry }) {
  if (!Array.isArray(commands) || !commands.every(s => typeof s === 'string') ||
      typeof entry !== 'string') return false;
  const calls = commands.filter(cmd => cmd.includes('tools/release-checks/'));
  if (calls.length !== 1 || calls[0] !== releaseTestCommand) return false;
  const first = entry.split(/[\r\n\u2028\u2029]/).map(s => s.trim())
    .find(s => s && !s.startsWith('//'));
  return first === "import './checks.test.mjs';";
}

// S22. The join also binds the result to this invocation and checkout.
export function completeRun({ run, checkout, expected, report }) {
  const text = s => typeof s === 'string' && s.trim().length > 0;
  return text(run) && text(checkout) && report?.run === run &&
    report.start === checkout && report.end === checkout &&
    completedPlan({ expected, report });
}

// S23. The exit status confirms an outcome. It cannot identify a failed check.
export function observedFailures({ channel, status, reports }) {
  if (!Array.isArray(reports) || reports.length !== 1) return null;
  const r = reports[0];
  const count = n => Number.isSafeInteger(n) && n >= 0;
  if (!r || r.channel !== channel || !count(r.pass) || !count(r.fail) ||
      !Number.isSafeInteger(r.pass + r.fail) || r.pass + r.fail === 0 ||
      status !== (r.fail === 0 ? 0 : 1)) return null;
  if (channel === 'conformance' && r.executed === r.pass + r.fail &&
      Array.isArray(r.names) && r.names.length === r.fail &&
      r.names.every(name => typeof name === 'string' && name.trim()))
    return { failures: r.fail, names: r.names };
  if (channel === 'byte-vectors' && r.observed === r.fail)
    return { failures: r.fail, names: [] };
  return null;
}

// S24. A hint for a command that has already failed. Never a verdict.
export function reportedPositions({ expected, tap }) {
  if (typeof tap !== 'string' || !Array.isArray(expected) ||
      !expected.every(name => typeof name === 'string' && name.trim()) ||
      new Set(expected).size !== expected.length) return [];
  const found = new Set();
  const grouped = tap.split(/\r?\n/).includes('# Subtest: ' + releaseSuite);
  const failure = grouped ? /^    not ok ([1-9]\d*) - (.+)$/gm : /^not ok ([1-9]\d*) - (.+)$/gm;
  for (const [, number, label] of tap.matchAll(failure)) {
    const n = Number(number);
    if (n <= expected.length && expected[n - 1] === label) found.add(n);
    if (found.size === 5) break;
  }
  return [...found];
}
