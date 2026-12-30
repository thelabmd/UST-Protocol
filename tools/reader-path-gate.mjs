// SPDX-License-Identifier: Apache-2.0
// @assurance 2 canfail:yes — run the documented paths against the reference vector, client and CLI
// #191. Use the same Markdown the reader sees. The checkout can check its own claims offline.
// Published versions and the live publisher witness are separate, dated observations.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { ASSURANCE_AXES, projectTier, resolveByDiscovery, verify } from 'ust-protocol';
import { verify as standalone } from '../docs/ust-verify.mjs';
import { readerIntroduction, observationCases, tableCases, descriptionCases, cardCases, checkVerdicts } from './lib/read-verdict-guide.mjs';
import { altOf } from './lib/readme-image.mjs';
import { readerSelector, exampleResult } from './release-checks/policy.mjs';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');
const readJSON = path => JSON.parse(read(path));
const readme = read('README.md');
const section = (text, start, end) => {
  const offset = text.indexOf(start);
  const stop = end ? text.indexOf(end, offset + start.length) : text.length;
  assert(offset >= 0 && stop > offset, 'missing section ' + start);
  return text.slice(offset, stop);
};
const intro = readerIntroduction(readme);
const lightRecipe = read('examples/ust-verify-recipe.md');
const highRecipe = read('examples/ust-sample-HIGH-recipe.md');
const cliPage = read('packages/ust-cli/README.md');
const mcpPage = read('packages/ust-mcp/README.md');
const agents = read('docs/llms.txt');

function run(args, input = '') {
  const child = spawnSync(process.execPath, args, {
    cwd: fileURLToPath(root), input, encoding: 'utf8', env: {}, timeout: 15000,
  });
  assert(!child.error && !child.signal, 'reader command failed to finish');
  return child;
}
function block(text, lang) {
  const matches = [...text.matchAll(/^\x60{3}(\w+)\n([\s\S]*?)^\x60{3}$/gm)].filter(m => m[1] === lang);
  assert.equal(matches.length, 1, 'expected a single ' + lang + ' block');
  return matches[0][2].trimEnd();
}

// Start at the link, then check the signed document against its independent test vector.
// The name-form sample remains a useful third outcome. Do not repair it or patch signed bytes.
const lightPath = 'examples/ust-sample-LIGHT.json';
const linked = text => text.match(/\[LIGHT example\]\(\.\/(examples\/[\w-]+\.json)\)/)?.[1];
assert.equal(linked(intro), lightPath, 'the first link must select the offline sample');
const light = readJSON(linked(intro));
const vector = readJSON('vectors/conformance-vectors.json').vectors.find(v => v.id === 'partition-kind-captured-admitted');
assert(isDeepStrictEqual(light, vector?.doc), 'the offline sample differs from its conformance vector');
const changed = structuredClone(light);
assert.equal(changed.state.data.d.value.v, '0');
changed.state.data.d.value.v = '1';
const named = readJSON('examples/ust-sample.json');
const pair = readJSON('examples/ust-sample-HIGH.json');
const genesis = readJSON('examples/ust-sample-HIGH-genesis.json');
assert.equal((await standalone(light, { context: 'data' })).result, 'VALID:LIGHT');
assert.match(intro, /\[LIGHT example\].*returns `VALID:LIGHT` offline/);
assert.match(lightRecipe, /\[Open the signed observation\]\(\.\/ust-sample-LIGHT\.json\)/);

function example(text, expected) {
  const code = block(text, 'js');
  const promised = code.match(/\/\/ → ([^\n]+)/)?.[1] ?? block(text, 'text');
  const { status, stdout } = run(['--input-type=module'], code);
  return exampleResult({ status, output: stdout.replace(/[\r\n]+$/, ''), printed: promised, expected });
}
assert(example(intro, 'VALID:LIGHT'), 'README example or expected verdict changed');
assert(example(section(readme, '## ●  Build with it', '## ●  The `ust` CLI'), 'VALID:LIGHT'),
  'the signing example must construct a verifiable LIGHT observation');
assert(example(lightRecipe, 'VALID:LIGHT self-asserted\nINVALID -\nINDETERMINATE self-asserted'),
  'offline example must start with a valid document, then show damage and an unresolved name');
assert(example(highRecipe, [
  'INDETERMINATE self-asserted -', 'INDETERMINATE self-asserted -',
  'INDETERMINATE consumer-override false', 'VALID:HIGH consumer-override false',
].join('\n')), 'the assertion and its explicit acceptance must stay distinguishable');

// Exercise the unavailable-witness branch of discovery without making a network request.
const requests = new Set();
const { verdict } = await resolveByDiscovery(pair, { context: 'data' }, {
  fetchImpl: async url => {
    const path = new URL(url).pathname;
    requests.add(path);
    if (path === '/.well-known/ust-genesis') return Response.json(genesis);
    return new Response(null, { status: path === '/.well-known/ust-witness' ? 503 : 404 });
  },
});
assert(requests.has('/.well-known/ust-witness'), 'discovery stopped before trying the witness');
assert.equal(verdict.result, 'INDETERMINATE', 'a missing witness cannot establish the domain');
// The fixtures, projection and published representations have distinct sources.
const { verdictCases } = readJSON('tools/release-checks/vectors.json');
const live = ASSURANCE_AXES.identity.flatMap(identity => ASSURANCE_AXES.time.map(time => [
  identity, time, projectTier({ integrity: 'valid', freshness: 'unverified', identity, time }),
]));
checkVerdicts(verdictCases, live, 'projectTier');
checkVerdicts(verdictCases, tableCases(readme), 'README.md');
const corePage = read('packages/ust-protocol/README.md');
readerIntroduction(corePage, 'verify-a-document');
checkVerdicts(verdictCases, tableCases(corePage), 'package README');
checkVerdicts(verdictCases, descriptionCases(altOf(readme, 'ust-tiers')), 'tier illustration alt text');
const publisher = /\(https:\/\/raw\.githubusercontent\.com\/noospheremd\/ust-anchors\/[a-f0-9]{40}\/public-proof\/transcript\.ust\.json\)/;
const revision = intro.match(publisher)?.[0];
assert(revision && highRecipe.includes(revision), 'keep the same revision-pinned observation on both paths');
const anchoredNames = verdictCases.filter(([, t, level]) => t === 'anchored' && level !== 'LIGHT');
checkVerdicts(anchoredNames, observationCases(intro), 'publisher witness and TOP condition');
for (const text of [section(readme, '### If you are an AI agent', '## ●  What this is'), agents]) {
  const plain = text.replaceAll('`', '').replace(/\s+/g, ' ');
  assert.match(plain, /key-form.{0,65}VALID:LIGHT offline/i);
  assert.match(plain, /name.{0,80}gives INDETERMINATE/i);
  assert.match(plain, /corroborated identity.{0,45}stays at HIGH/i);
  assert(plain.includes('independently_verified: false'), 'agent instructions lost override provenance');
}

// The binary decides the exit status. Check the three paths separately from the help
// and its generated copies so a consistently wrong table still fails.
const cli = (...args) => ['packages/ust-cli/index.mjs', ...args];
function verifyCLI(doc, result, code, ...args) {
  const { status, stdout } = run(cli('verify', '-', '--offline', ...args), JSON.stringify(doc));
  assert.equal(status, code, 'unexpected exit for ' + result);
  assert.equal(stdout.trimStart().split(/\s+/)[0], result, 'CLI verdict differs from the documented result');
  return stdout;
}
for (const [doc, result, code] of [[light, 'VALID:LIGHT', 0], [changed, 'INVALID', 1], [named, 'INDETERMINATE', 2]]) {
  const report = verify(doc, { context: 'data' });
  assert.equal(report.result, result);
  if (result === 'INDETERMINATE') assert(!Object.hasOwn(report, 'tier'), 'no tier on unresolved evidence');
  else assert.equal(report.tier, result === 'INVALID' ? 'NONE' : 'LIGHT');
  verifyCLI(doc, result, code);
}
verifyCLI(pair, 'INDETERMINATE', 2, '--genesis', 'examples/ust-sample-HIGH-genesis.json', '--no-fork-confirmed');
const help = run(cli());
assert.equal(help.status, 0);
const exitLegend = text => text.includes('exit 0 = VALID, 1 = INVALID, 2 = INDETERMINATE') && !text.includes('1 = not');
const references = [help.stdout + help.stderr, cliPage, altOf(readme, 'ust-cli'),
  section(readme, '## ●  The `ust` CLI', '## ●  What it proves').split('</picture>').at(-1)];
for (const suffix of ['', '-light']) {
  // Accessible descriptions and painted text are distinct surfaces. A right answer
  // in one of them must never mask a wrong answer in the other.
  const surfaces = name => {
    const svg = read('.github/' + name + suffix + '.svg');
    const description = svg.match(/<desc\b[^>]*>([\s\S]*?)<\/desc>/)?.[1] ?? '';
    const labels = [...svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)].map(m => m[1]).join(' ');
    return [description, labels];
  };
  references.push(...surfaces('ust-cli'));
  const panel = 'ust-tiers' + suffix;
  const tierSvg = read('.github/' + panel + '.svg');
  checkVerdicts(verdictCases, cardCases(tierSvg), panel + ' visible cards');
  checkVerdicts(verdictCases, descriptionCases(surfaces('ust-tiers')[0]), panel + ' description');
}
assert(references.every(exitLegend), 'CLI help, examples and both rendered themes must agree on all three statuses');
assert(cliPage.includes('On its own it cannot establish HIGH'), 'document the limitation of the consumer assertion');

// Scan active installation commands only. Recorded releases and incident histories
// are evidence of earlier versions and must remain reproducible.
const packages = readJSON('package.json').workspaces;
const names = new Set(packages.map(path => readJSON(path + '/package.json').name));
const pages = ['README.md', 'extension/README.md', 'docs/llms.txt',
  'examples/ust-verify-recipe.md', 'examples/ust-sample-HIGH-recipe.md',
  ...packages.map(path => path + '/README.md')];
function selectors(text) {
  const found = [];
  for (const [, args] of text.matchAll(/\b(?:npm\s+(?:i|install)|npx)[ \t]+([^\x60\n<#]+)/g)) {
    for (const raw of args.split(/\s+/)) {
      const arg = raw.replace(/^['"]|[.'",)]+$/g, '');
      const name = arg.split(/(?<!^)@/)[0];
      if (names.has(name)) found.push({ name, arg });
    }
  }
  return found;
}
for (const path of pages) {
  const commands = selectors(read(path));
  assert(commands.every(readerSelector), path + ' selects a non-default distribution in a reader command');
}
for (const path of ['packages/ust-protocol/README.md', 'extension/README.md']) {
  assert(selectors(read(path)).some(x => x.name === 'ust-protocol'), path + ' lost the core install command');
}
function clientMatches(page) {
  const client = JSON.parse(block(page, 'json')).mcpServers?.ust;
  if (client?.command !== 'npx' || !Array.isArray(client.args)) return false;
  const command = [client.command, ...client.args].join(' ');
  return page.includes('\n' + command + '\n') && page.includes('claude mcp add ust -- ' + command + '\n') &&
    selectors(command).some(x => x.name === '@ust-protocol/mcp' && readerSelector(x));
}
assert(clientMatches(mcpPage), 'the MCP client and shell must start the same published package');

// Exercise the actual server entry point and the offline tool boundary. Non-valid results
// travel inside the structured tool error by default. Check both the envelope and the verdict.
const observations = [
  [light, 'VALID:LIGHT'], [changed, 'INVALID'], [named, 'INDETERMINATE'],
  [pair, 'INDETERMINATE', { genesis, noForkConfirmed: true }],
];
const requestsMCP = [
  { id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {},
    clientInfo: { name: 'documentation-check', version: '1.0.0' } } },
  { method: 'notifications/initialized' },
  { id: 2, method: 'tools/list', params: {} },
  ...observations.map(([doc, , opts], i) => ({ id: i + 3, method: 'tools/call',
    params: { name: 'ust_verify', arguments: { json: JSON.stringify(doc), context: 'data', offline: true, ...opts } } })),
];
const bin = readJSON('packages/ust-mcp/package.json').bin;
const server = typeof bin === 'string' ? bin : Object.values(bin)[0];
const rpc = run(['packages/ust-mcp/' + server], requestsMCP.map(request =>
  JSON.stringify({ jsonrpc: '2.0', ...request })).join('\n') + '\n');
assert.equal(rpc.status, 0, 'MCP server failed to start');
const messages = rpc.stdout.trim().split('\n').filter(Boolean).map(line => JSON.parse(line));
assert(messages.find(r => r.id === 1)?.result, 'MCP initialization failed');
const list = messages.find(r => r.id === 2)?.result;
assert(list?.tools?.length && !list.nextCursor, 'incomplete MCP tool inventory');
const guidance = list.tools.find(t => t.name === 'ust_verify')?.description;
assert(guidance?.includes('noForkConfirmed alone cannot establish HIGH') &&
  guidance.includes('authoritative identity and anchored time'), 'MCP guidance lost the conditions for HIGH or TOP');
for (const [i, [, expected]] of observations.entries()) {
  const reply = messages.find(r => r.id === i + 3)?.result;
  assert(reply?.content?.[0]?.type === 'text', 'missing MCP reply');
  assert.equal(!!reply.isError, !expected.startsWith('VALID:'), 'MCP error flag');
  const body = JSON.parse(reply.content[0].text);
  assert.equal((reply.isError ? body.verdict : body)?.result, expected, 'MCP verification result');
}
const table = text => [...text.matchAll(/^\| `(ust_\w+)`\s*\|/gm)].map(m => m[1]).sort();
const available = '### Available in `1.0.0-rc.61` and this tree';
const added = '### Additional tools in this tree';
// Captured with tools/list from a clean @ust-protocol/mcp@1.0.0-rc.61 install on 2026-12-30.
// This is a fixed comparison release, independent of the mutable npm tags.
const rc61 = [
  'ust_anchor_verify',
  'ust_build_cadence',
  'ust_build_genesis',
  'ust_build_key_log',
  'ust_build_observation',
  'ust_canon',
  'ust_combine_attestation',
  'ust_combine_derivation',
  'ust_fork_choice',
  'ust_key_id',
  'ust_resolve',
  'ust_resolve_cadence',
  'ust_verify',
  'ust_verify_stream'
];
function inventory(page) {
  return isDeepStrictEqual(table(section(page, available, added)), rc61) &&
    isDeepStrictEqual(table(page), list.tools.map(t => t.name).sort());
}
assert(inventory(mcpPage), 'MCP table differs from the release inventory or the running server');

// Check the display in isolation. No demo signing, network or production inputs.
import { demoResult } from '../packages/ust-mcp/demo-output.mjs';
function labeled(line, result) {
  return !line.includes('\n') && line.includes('[DEMO ONLY · local training chain]') && line.includes(result);
}
for (const result of ['VALID:HIGH', 'INDETERMINATE', 'INVALID']) {
  assert(labeled(demoResult('test', { result }), result), 'demo verdict lost its local scope');
}
const demo = read('packages/ust-mcp/demo-noosphere.mjs');
assert(demo.includes('cannot authenticate a production Noosphere signature') &&
  (demo.match(/console\.log\(demoResult\(/g) ?? []).length === 3, 'all three demo verdicts must carry a warning');

// Negative controls mutate reader-facing inputs, including a false promise that still exits zero.
assert(!example(intro.replace('→ VALID:LIGHT', '→ VALID:HIGH'), 'VALID:HIGH'));
assert(linked(intro.replace(lightPath, 'examples/ust-sample.json')) !== lightPath);
assert(!exitLegend('exit 0 = VALID, 1 = not'));
assert(selectors('npm i ust-protocol@rc').some(x => !readerSelector(x)));
assert(!clientMatches(mcpPage.replace('"@ust-protocol/mcp@latest"', '"@ust-protocol/mcp@rc"')));
assert(!inventory(mcpPage.replace('| `ust_verify` |', '| `ust_missing` |')));
assert(!labeled('VALID:HIGH', 'VALID:HIGH'));
console.log('  ✓ README links, recipes, identity and time, CLI exits, install commands, MCP tools and demo warnings');
