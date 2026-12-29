#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// The publisher tests copy this file into an isolated bin directory as "npm".
// There is no network client or fallback to another npm executable.
const { appendFileSync, copyFileSync, readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const db = join(__dirname, 'line.json');
const line = JSON.parse(readFileSync(db, 'utf8'));
const [cmd, ...args] = process.argv.slice(2);
const name = cmd === 'view'
  ? Object.keys(line).find((n) => args[0] === n || args[0] === n + '@' + line[n].version)
  : JSON.parse(readFileSync('package.json', 'utf8')).name;
const row = line[name];
const record = (op) => appendFileSync(join(__dirname, 'calls'), op + ' ' + name + '\n');
const save = () => writeFileSync(db, JSON.stringify(line));
const emit = (value) => process.stdout.write(JSON.stringify(value));
if (!row) process.exit(90);

if (cmd === 'view') {
  record(cmd);
  if (row.unknown) process.exit(91);
  if (args[0] === name && args[1] === 'versions' && args[2] === 'dist-tags') {
    const latest = row.current ? row.version : '0.0.1';
    emit({ versions: row.exists ? ['0.0.1', row.version] : ['0.0.1'], 'dist-tags': { latest, rc: '0.0.1' } });
  } else if (args[1] === 'version' && row.exists) emit(row.version);
  else if (args[1] === 'version') {
    emit({ error: { code: 'E404' } });
    process.exitCode = 1;
  } else process.exit(92);
} else if (cmd === 'pack' && args.includes('--ignore-scripts') && args.includes('--pack-destination')) {
  record(cmd);
  copyFileSync('fixture.tgz', join(args[args.indexOf('--pack-destination') + 1], 'fixture.tgz'));
  process.stdout.write('fixture.tgz');
} else if (cmd === 'publish' && args.join(' ') === '--tag latest' && !row.exists) {
  record('publish-latest');
  row.exists = true;
  row.current = !row.keepOldTag;
  if (row.moveEarlierTag) line[row.moveEarlierTag].current = false;
  save();
} else {
  record('unexpected');
  process.exit(93);
}
