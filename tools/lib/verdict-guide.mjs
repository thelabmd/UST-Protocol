// SPDX-License-Identifier: Apache-2.0
// Render one projection in the two READMEs and in both forms of the tier illustration.
// The independent answers live with the release-check vectors. Never generate them here.
import { commonEvidence } from '../release-checks/policy.mjs';
import { ASSURANCE_AXES, projectTier } from 'ust-protocol';

const { identity, time } = ASSURANCE_AXES;
export const tierCases = identity.flatMap(i => time.map(t => [i, t, projectTier({
  integrity: 'valid', identity: i, time: t, freshness: 'unverified',
})]));

const code = value => '`' + value + '`';
const row = cells => '| ' + cells.join(' | ') + ' |';
const matrix = [
  row(['Identity / time', ...time.map(code)]),
  row(['---', ...time.map(() => '---')]),
  ...identity.map(i => row([code(i), ...tierCases.filter(([id]) => id === i)
    .map(([, , tier]) => code('VALID:' + tier))])),
].join('\n');

export function withVerdictTable(page) {
  const block = /^<!-- ust:verdict-table -->\n[\s\S]*?^<!-- \/ust:verdict-table -->$/gm;
  if (page.match(block)?.length !== 1 ||
      page.match(/<!-- ust:verdict-table -->/g)?.length !== 1 ||
      page.match(/<!-- \/ust:verdict-table -->/g)?.length !== 1) {
    throw new Error('Expected one marked verdict table');
  }
  return page.replace(block, '<!-- ust:verdict-table -->\n' + matrix + '\n<!-- /ust:verdict-table -->');
}

export function tierCard(tier) {
  const pairs = tierCases.filter(([, , outcome]) => outcome === tier).map(([i, t]) => [i, t]);
  return {
    chip: 'VALID:' + tier,
    facts: commonEvidence({ pairs }),
    rows: pairs.map(pair => pair.join(' + ')),
  };
}

export const tierDescription = [
  'For a valid document, read each pair as identity + time.',
  ...['LIGHT', 'HIGH', 'TOP'].map(tierCard).map(({ chip, facts, rows }) =>
    chip + ' (' + facts.join(', ') + ') for ' + rows.join(' or ') + '.'),
  'A key alone cannot confirm a publisher name. Check the basis for any consumer override.',
  'An anchor proves the data existed by a point in time. Stream completeness is separate.',
  'INVALID means a check failed. INDETERMINATE means a required claim remains unresolved.',
].join(' ');
