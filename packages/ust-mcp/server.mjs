#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// The MCP server exposes the protocol tool registry via JSON-RPC on stdio.
// From the checkout root after `npm ci`, run `node packages/ust-mcp/server.mjs`.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { listTools, dispatch } from './index.mjs';
// #43 — ONE seam for this package: every outbound call inherits the label, so a new call site cannot forget it.
const UA = 'ust/1.0 (ust-mcp/1.0.0-rc.63; +https://github.com/thelabmd/UST-Protocol)';
const ustFetch = (url, init = {}) => fetch(url, { ...init, headers: { ...(init?.headers || {}), 'user-agent': UA } });

// VERSION is read from THIS package's own manifest — never hardcoded (a hardcoded copy silently drifted to rc.7
// while package.json climbed; a stale advertised version is a safety lie, so the manifest is the ONE source).
let VERSION = 'unknown', packageName;
try {
  const manifest = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
  VERSION = manifest.version;
  packageName = manifest.name;
} catch { /* leave 'unknown' */ }
// Version handshake: report the resolved ust-protocol version too. A stale verifier gives confident WRONG
// verdicts, so WHICH protocol build is loaded is safety-relevant, not cosmetic. (ust-protocol doesn't export
// ./package.json, so resolve its entry and read the sibling manifest.)
let protoVersion = 'unknown';
try {
  const require = createRequire(import.meta.url);
  protoVersion = JSON.parse(readFileSync(join(dirname(require.resolve('ust-protocol')), 'package.json'), 'utf8')).version;
} catch { /* leave 'unknown' */ }

const server = new Server({ name: 'ust-mcp', version: VERSION }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: listTools() }));
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const r = await dispatch(req.params.name, req.params.arguments || {});
  // #44: on an error, the MACHINE-STRUCTURED verdict rides along (not just the human string) so an agent branches.
  const payload = r.result ?? { error: r.error, ...(r.verdict ? { verdict: r.verdict } : {}) };
  return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], isError: !!r.isError };
});
await server.connect(new StdioServerTransport());
console.error('ust-mcp ' + VERSION + ' (ust-protocol ' + protoVersion + ') — stdio server ready, ' + listTools().length + ' tools');

// The executable is named ust-mcp. The package is scoped and only latest is maintained.
// Pin the observed version in the notice so a later tag change cannot alter the command.
if (!process.env.NO_UPDATE_CHECK && !process.env.CI) {
  const url = packageName && 'https://registry.npmjs.org/-/package/' + packageName.replace('/', '%2F') + '/dist-tags';
  if (url) ustFetch(url, { signal: AbortSignal.timeout(2500), redirect: 'error' })
    .then((r) => r.ok ? r.json() : null)
    .then((tags) => {
      const newest = tags?.latest;
      if (isRelease(VERSION) && isRelease(newest) && cmpVer(VERSION, newest) < 0) {
        console.error('  ⚠ ' + packageName + ' update available: ' + VERSION + ' → ' + newest +
          '  (run: npm i -g ' + packageName + '@' + newest + ')');
      }
    })
    .catch(() => { /* offline / registry down — never block the server */ });
}

// Only versions supported by the release line can enter a printed install command.
function isRelease(v) {
  return typeof v === 'string' && /^\d+\.\d+\.\d+(?:-rc\.\d+)?$/.test(v) &&
    v.match(/\d+/g).every((n) => Number.isSafeInteger(Number(n)) && String(Number(n)) === n);
}

// A final release outranks any -rc of the same core.
function cmpVer(a, b) {
  const parse = (v) => { const [core, pre] = String(v).split('-'); return [...core.split('.').map(Number), pre ? Number(pre.replace(/\D/g, '')) : Infinity]; };
  const pa = parse(a), pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
}
