// SPDX-License-Identifier: Apache-2.0
// @assurance 2 canfail:cited:tools/light-variant-gate.mjs — light bytes derived from the verified dark originals
// Check dark generators first so a missing pair cannot disappear from this directory walk.
// The default writes the derived light variants. CI passes --check and leaves both themes intact.
import { readFileSync, readdirSync } from 'node:fs';
import { toLight, unmappedColours, lightName, isDarkOnly, emitArtwork } from './lib/readme-image.mjs';

const DIR = new URL('../.github/', import.meta.url);
// dark-only panels are excluded WITH their reason: a TUI panel is dark on a light page too (see readme-image.mjs).
const darks = readdirSync(DIR).filter((f) => f.endsWith('.svg') && !f.endsWith('-light.svg') && !isDarkOnly(f.replace(/\.svg$/, '')));

let unmapped = 0;
for (const f of darks) {
  const src = readFileSync(new URL(f, DIR), 'utf8');
  const missing = unmappedColours(src);
  if (missing.length) { console.error(`  ✗ ${f} uses colours the palette does not map: ${missing.join(' ')}`); unmapped++; }
  emitArtwork(new URL(lightName(f.replace(/\.svg$/, '')) + '.svg', DIR), toLight(src));
}
if (unmapped) process.exit(1);
console.log(`  ✓ ${darks.length} light variants from the dark originals`);
