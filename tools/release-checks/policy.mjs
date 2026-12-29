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
