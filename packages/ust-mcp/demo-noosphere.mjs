// SPDX-License-Identifier: Apache-2.0
// A real noosphere space-weather state through the verify ladder. Shows exactly what an agent LEARNS at each
// tier and what it STILL doesn't know. Data is live NOAA SWPC; keys are DEMO stand-ins (not noosphere's real
// key), so identity is honestly "self-asserted" until we supply a genesis. (These are the same results
// ust_verify / ust_resolve return over the MCP.)
import * as P from 'ust-protocol';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { demoResult } from './demo-output.mjs';

function kp(seedHex) {
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]), format: 'der', type: 'pkcs8' });
  const pubRaw = createPublicKey(priv).export({ format: 'der', type: 'spki' }).slice(-32);
  return { priv, pubB64: pubRaw.toString('base64url'), key_id: P.keyId(pubRaw.toString('base64url')) };
}
const ROOT = kp('a0'.repeat(32));   // stands in for noosphere.md's genesis / name-binding root
const OP = kp('0b'.repeat(32));     // stands in for noosphere.md's operational signing key
const signOP = (s) => P.seal(s, OP.priv, OP.pubB64), signROOT = (s) => P.seal(s, ROOT.priv, ROOT.pubB64);

// 1 ── REAL space-weather data (live NOAA SWPC), with a fallback if the sandbox is offline
async function fetchSW() {
  try {
    const kpJson = await (await fetch('https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json', { signal: AbortSignal.timeout(8000) })).json();
    const last = kpJson[kpJson.length - 1];   // { time_tag, Kp: <number>, a_running, station_count }
    const windJson = await (await fetch('https://services.swpc.noaa.gov/products/summary/solar-wind-speed.json', { signal: AbortSignal.timeout(8000) })).json();
    const w = windJson[0];                     // { proton_speed: <number>, time_tag }
    // UST is string-only — the capture boundary stringifies the source numbers VERBATIM (no rounding).
    return { kp: String(last.Kp), kp_time: last.time_tag, wind: String(w.proton_speed), src: 'NOAA SWPC (LIVE)' };
  } catch { return { kp: '3.33', kp_time: '2026-07-05T00:00:00', wind: '530', src: 'NOAA SWPC (fallback — sandbox offline)' }; }
}
const sw = await fetchSW();

// 2 ── build the UST 1.0 doc as noosphere would (captured partitions), sign with the operational key
const t = { generated_at: '2026-07-05T15:00:03Z', valid_from: '2026-07-05T15:00:00Z', valid_to: '2026-07-05T16:00:00Z' };
const state = P.buildState({ domain_shard: 'noosphere.md', ust_id: 'ust:20260705.15', key_id: OP.key_id, class: 'observation' }, t,
  { kp: { kind: 'captured', value: { index: sw.kp, observed_at: sw.kp_time } }, solar_wind: { kind: 'captured', value: { speed_km_s: sw.wind } } });
const doc = signOP(state);

console.log('WARNING — DEMO ONLY. The real domain noosphere.md is a label in this simulation.');
console.log('The demo creates its own training chain and asserts trust locally. It cannot authenticate a production Noosphere signature.');
console.log('\n  DATA: ' + sw.src + ' — Kp=' + sw.kp + ' · solar wind=' + sw.wind + ' km/s');
console.log('  DOC : ' + JSON.stringify(doc).length + ' bytes, signed. data + hashes + sig — the agent receives THIS.\n');

// Verify the same name-form observation first on its own, then with the local training chain.
const light = P.verify(doc, { context: 'data' });
console.log(demoResult('Document alone', light));

// 4 ── HIGH: supply noosphere.md's genesis + key-log → name authority
const genesis = signROOT(P.buildGenesis({ domain_shard: 'noosphere.md', ust_id: 'ust:20260101.00', key_id: ROOT.key_id }, t, ROOT.pubB64));
const add = signROOT(P.buildKeyLogEntry({ domain_shard: 'noosphere.md', ust_id: 'ust:20260101.0001', key_id: ROOT.key_id }, t, { op: 'add', pub: OP.pubB64, new_key_id: OP.key_id }, P.contentHash(genesis)));
const high = P.verify(doc, { genesis, keylog: [add], noForkConfirmed: true, context: 'data' });
console.log(demoResult('Local chain and caller assertion', high));

// Keep the original signature and change the observation.
const tampered = JSON.parse(JSON.stringify(doc)); tampered.state.data.kp.value.index = '9';   // fake a severe storm
console.log(demoResult('Changed reading', P.verify(tampered, { context: 'data' })));

console.log('A name needs evidence. A caller assertion alone cannot establish HIGH.');
console.log('For a production check, verify the original transcript with the publisher records and independently chosen trust policy.');
