// SPDX-License-Identifier: Apache-2.0
// S18. An inventory slot has one reader per phase. A started read with no
// answer cannot certify that this runner never saw the version.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { observe } from './registry.mjs';
import { failedObservation, publishAction } from './policy.mjs';

export function journal(directory, binding) {
  if (!isAbsolute(directory)) throw new Error('Expected the release job directory');
  const root = join(directory, 'ust-publication');
  const load = name => JSON.parse(readFileSync(join(root, name), 'utf8'));
  binding ??= load('history').binding;
  const [, , line] = JSON.parse(binding);
  const has = name => existsSync(join(root, name));
  const save = (name, value) => writeFileSync(join(root, name), JSON.stringify({ binding, value }),
    { flag: 'wx', mode: 0o600 });
  const read = name => {
    const saved = load(name);
    if (saved.binding !== binding) throw new Error('Wrong release observation');
    return saved.value;
  };

  function lookup(phase, pkg) {
    const i = line.findIndex(([name, version]) => name === pkg.name && version === pkg.version);
    if (i < 0) throw new Error('Unknown release coordinate');
    const key = phase + '-' + i;
    save(key + '-started', true);
    const trace = [];
    let result;
    try {
      result = observe(pkg, outcome => trace.push(outcome));
    } catch (error) {
      save(key, failedObservation({ trace }));
      throw error;
    }
    const action = publishAction({ args: [], version: pkg.version, observation: result });
    const state = { publish: 'pending', skip: 'current', lagging: 'lagging', reject: 'conflict' }[action];
    save(key, state);
    return result;
  }

  function snapshot(phase) {
    return Object.fromEntries(line.map(([name, version], i) => {
      const key = phase + '-' + i;
      if (read(key + '-started') !== true) throw new Error('Missing start of release observation');
      return [name + '@' + version, read(key)];
    }));
  }

  function unseen(i) {
    return ['delivery', 'comparison', 'plan'].every(phase => {
      const key = phase + '-' + i;
      if (!has(key + '-started')) return !has(key);
      return has(key) && ['pending', 'unavailable'].includes(read(key));
    });
  }

  return { root, has, save, read, lookup, snapshot, unseen };
}

// Only the release mirror passes this explicit argument to the two gates.
// Their ordinary CI and standalone invocations have no release side effects.
export function gateObserver(phase, args = process.argv.slice(2)) {
  if (!args.length) return { lookup: observe, complete() {} };
  if (args.length !== 2 || args[0] !== '--release-observations' ||
      !['delivery', 'comparison'].includes(phase)) throw new Error('Invalid release observation request');
  const log = journal(args[1]);
  return {
    lookup: pkg => log.lookup(phase, pkg),
    complete: result => log.save(phase + '-result', result),
  };
}
