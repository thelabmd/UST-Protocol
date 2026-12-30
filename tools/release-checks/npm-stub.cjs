#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// The publisher tests copy this file into an isolated bin directory as "npm".
// There is no network client or fallback to another npm executable.
const { appendFileSync, copyFileSync, readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const db = join(__dirname, 'line.json');
const line = JSON.parse(readFileSync(db, 'utf8'));
const [cmd, ...args] = process.argv.slice(2);
const archive = cmd === 'pack' && !args.includes('--pack-destination');
const name = cmd === 'view' || archive
  ? Object.keys(line).find((n) => args[0] === n || args[0] === n + '@' + line[n].version)
  : JSON.parse(readFileSync('package.json', 'utf8')).name;
const row = line[name];
const record = (op) => appendFileSync(join(__dirname, 'calls'), op + ' ' + name + '\n');
const save = () => writeFileSync(db, JSON.stringify(line));
const emit = (value) => process.stdout.write(JSON.stringify(value));
if (!row) process.exit(90);

if (cmd === 'view') {
  record(cmd);
  if (row.unknown || (row.accepted && row.readError)) process.exit(91);
  if (row.accepted && row.after !== undefined) {
    const elapsed = readFileSync(join(__dirname, 'delays'), 'utf8').trim().split('\n').reduce((n, s) => n + Number(s), 0);
    if (elapsed >= row.after) {
      row.exists = true;
      row.current = !row.keepOldTag;
      save();
    }
  }
  if (args[0] === name && args[1] === 'versions' && args[2] === 'dist-tags') {
    if (row.noCatalogue && !row.exists) {
      emit({ error: { code: 'E404' } });
      process.exit(1);
    }
    const versions = row.exists && !(row.accepted && row.disagree) ? ['0.0.1', row.version] : ['0.0.1'];
    if (row.newer) versions.push('99.0.0');
    const latest = row.newer ? '99.0.0' : row.current && !row.disagree ? row.version : '0.0.1';
    emit({ versions, 'dist-tags': { latest, rc: '0.0.1' } });
  } else if (args[1] === 'version' && row.exists) emit(row.version);
  else if (args[1] === 'version') {
    emit({ error: { code: 'E404' } });
    process.exitCode = 1;
  } else process.exit(92);
} else if (archive && args[0] === name + '@' + row.version && args.includes('--ignore-scripts') && row.exists) {
  record('archive');
  copyFileSync(join(__dirname, row.archive), 'fixture.tgz');
} else if (cmd === 'pack' && args.includes('--ignore-scripts') && args.includes('--pack-destination')) {
  record(cmd);
  if (row.brokenPack) process.exit(96);
  copyFileSync('fixture.tgz', join(args[args.indexOf('--pack-destination') + 1], 'fixture.tgz'));
  process.stdout.write('fixture.tgz');
} else if (cmd === 'publish' && args.join(' ') === '--tag latest') {
  if (row.accepted || row.exists) {
    record('publish-duplicate');
    process.exit(94);
  }
  record('publish-latest');
  row.accepted = true;
  row.exists = row.after === undefined;
  row.current = row.exists && !row.keepOldTag;
  if (row.moveEarlierTag) line[row.moveEarlierTag].current = false;
  save();
  if (row.lostReply) process.exit(95);
} else {
  record('unexpected');
  process.exit(93);
}
