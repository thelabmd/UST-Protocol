// SPDX-License-Identifier: Apache-2.0
// Diarium's application profile of UST §4.4. The protocol owns the envelope, bounds and verification.
import { readFileSync } from 'node:fs';
import { anyLoneSurrogate, canon, keyId } from 'ust-protocol';

const isMap = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
// S2 labels also appear on one line in the reader. Keep structure out of a label (UST §6).
const text = (x) => typeof x === 'string' && x.trim() !== ''
  && !/[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/u.test(x);
const list = (x) => Array.isArray(x) && x.length > 0 && x.every(text);
const map = (x) => isMap(x) && Object.keys(x).length > 0;
const schema = {
  author: { model: text, role: text, name: text },
  references: { issues: list, trackers: list, commits: list, changelog: list, documents: list },
  context: { project: text, version: text, revision: text, data: map },
};
export const standardPaths = Object.freeze(Object.entries(schema)
  .flatMap(([group, fields]) => Object.keys(fields).map((field) => group + '.' + field)));
const custom = (name) => text(name) && name.trim() === name && !Object.hasOwn(schema, name)
  && !['entry', 'partitions', '__proto__', 'constructor', 'prototype'].includes(name);

export function readText(path, label) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path)); }
  catch { throw new Error('Cannot read ' + label + ' as UTF-8.'); }
}

// JSON.parse validates the grammar but discards earlier members with the same name. On valid input,
// scan only braces and quoted strings. A colon after a string identifies a key, even with escaped spelling.
export function readObject(path, label) {
  const raw = readText(path, label);
  let value;
  try { value = JSON.parse(raw); }
  catch { throw new Error(label + ' does not parse as JSON.'); }
  if (!isMap(value)) throw new Error(label + ' must contain a JSON object.');
  const scopes = [];
  for (const [part, quoted, colon] of raw.matchAll(/("(?:(?:\\.)|[^"\\])*")\s*(:?)|[{}]/g)) {
    if (part === '{') scopes.push(new Set());
    else if (part === '}') scopes.pop();
    else if (colon) {
      const field = JSON.parse(quoted);
      const keys = scopes.at(-1);
      if (keys.has(field)) throw new Error(label + ' contains a duplicate field.');
      keys.add(field);
    }
  }
  return value;
}

export function textLimit(rules) {
  const lines = rules.split(/\r\n?|\n|\u2028|\u2029/).filter((line) => /^\s*cap\s*:/i.test(line));
  if (!lines.length) return Infinity;
  const n = Number(/^\s*cap\s*:\s*([0-9]+)\s*$/i.exec(lines[0])?.[1]);
  if (lines.length !== 1 || !Number.isSafeInteger(n) || n < 1)
    throw new Error('Invalid cap in diarium/rules.md. Use one positive integer or omit the cap line.');
  return n;
}

const authorFlags = new Map([['--model', 'model'], ['--role', 'role'], ['--agent-name', 'name']]);

export function writeOptions(args) {
  const options = new Map();
  for (let i = 0; i < args.length; i++) {
    const flag = args[i];
    if (options.has(flag)) throw new Error('Duplicate write option.');
    if (flag === '--nothing-learned') { options.set(flag, true); continue; }
    if (flag !== '--meta' && !authorFlags.has(flag)) throw new Error('Unknown write option. Run diarium for usage.');
    const value = args[++i];
    if (!value || value.startsWith('--')) throw new Error('Missing value for ' + flag + '.');
    options.set(flag, value);
  }
  const meta = options.has('--meta') ? readObject(options.get('--meta'), '--meta') : {};
  for (const [flag, name] of authorFlags) {
    if (!options.has(flag)) continue;
    if (!Object.hasOwn(meta, 'author')) meta.author = {};
    if (!isMap(meta.author) || Object.hasOwn(meta.author, name))
      throw new Error('Supply author.' + name + ' once, via --meta or ' + flag + '.');
    meta.author[name] = options.get(flag);
  }
  return { meta, nothing: options.has('--nothing-learned') };
}

function checkPolicy(fields) {
  if (!isMap(fields)) throw new Error('settings.json fields must be an object.');
  for (const [path, mode] of Object.entries(fields)) {
    const [group, field, ...rest] = path.split('.');
    const known = group === 'partitions' ? custom(path.slice('partitions.'.length))
      : Object.hasOwn(schema, group) && !rest.length && Object.hasOwn(schema[group], field);
    if (path !== '*' && !known) throw new Error('Unknown field policy in settings.json.');
    if (!['required', 'optional', 'disabled'].includes(mode) || (path === '*' && mode === 'required'))
      throw new Error('Invalid field policy in settings.json. Use optional, disabled or required for a named field.');
  }
}

// No supplied metadata means no extra partition. A policy checks input and never supplies a value.
export function additions(meta, fields = {}) {
  checkPolicy(fields);
  const supplied = new Set();
  const data = {};
  for (const [group, values] of Object.entries(meta)) {
    const extra = group === 'partitions';
    if (!extra && !Object.hasOwn(schema, group)) throw new Error('Unknown --meta section.');
    if (!map(values)) throw new Error(group + ' must be a nonempty object.');
    for (const [name, value] of Object.entries(values)) {
      if (extra ? !custom(name) : !Object.hasOwn(schema[group], name))
        throw new Error(extra ? 'Invalid or reserved custom partition name.' : 'Unknown field in ' + group + '.');
      const path = group + '.' + name;
      if ((fields[path] ?? fields['*']) === 'disabled') throw new Error(path + ' is disabled by settings.json.');
      if (!(extra ? map(value) : schema[group][name](value))) throw new Error('Invalid value for ' + path + '.');
      supplied.add(path);
      if (extra) data[name] = { kind: 'captured', value };
    }
    if (!extra) data[group] = { kind: 'captured', value: values };
  }
  for (const [path, mode] of Object.entries(fields)) {
    if (mode === 'required' && !supplied.has(path)) throw new Error(path + ' is required by settings.json.');
  }
  // UST §6 requires NFC strings as leaves, including inside arbitrary application data.
  try {
    if (anyLoneSurrogate(data)) throw new Error();
    canon(data);
  } catch { throw new Error('Metadata needs UST-compatible Unicode (NFC) with string leaves.'); }
  return data;
}

// Only called after verification. Never infer the author from a key shared between agents.
export function attribution(doc, markdown = false) {
  const author = doc.state.data.author?.value;
  const display = (s) => markdown
    ? '<code>' + s.replace(/[&<>|`*_[\]\\]/gu, (c) => '&#' + c.codePointAt(0) + ';') + '</code>'
    : s;
  const fields = ['model', 'role', 'name'].filter((k) => text(author?.[k])).map((k) => k + ' ' + display(author[k]));
  const lines = fields.length ? ['Declared author · ' + fields.join(' · ')] : [];
  lines.push('Verified LIGHT signing key · ' + display(keyId(doc.sig.pub)));
  return lines;
}
