// SPDX-License-Identifier: Apache-2.0
// Observe the submitted Markdown and SVG, without importing their generator.
import assert from 'node:assert/strict';
import { commonEvidence, guideAtEntry, verdictCoverage } from '../release-checks/policy.mjs';

const plain = text => text.replace(/[`*_]/g, '').trim();

// The repository uses ATX headings, inline links and pipe tables. Keep line numbers
// so the caller can still execute the original fenced example from this section.
const blank = token => ' '.repeat(token.length);
const withoutComments = page => page.replace(/<!--[\s\S]*?-->/g, m => m.replace(/[^\n]+/g, blank));

function visibleLines(page) {
  let fence;
  return withoutComments(page).split('\n').map(line => {
    if (fence) {
      if (fence.test(line)) fence = undefined;
      return blank(line);
    }
    const start = line.match(/^ {0,3}(`{3,}|~{3,})/);
    if (!start) return line;
    fence = new RegExp('^ {0,3}' + start[1][0] + '{' + start[1].length + ',}\\s*$');
    return blank(line);
  });
}

export function readerIntroduction(page, entry = '--verify-two-documents') {
  const lines = visibleLines(page);
  const headings = lines.flatMap((line, at) => {
    const m = line.match(/^ {0,3}(#{1,6}) +(.+)$/);
    return m ? [{ at, depth: m[1].length, label: plain(m[2]).toLowerCase() }] : [];
  });
  const slug = label => label.replace(/[^a-z0-9 -]/g, '').replaceAll(' ', '-');
  const starts = headings.filter(h => h.depth === 2 && slug(h.label) === entry);
  assert.equal(starts.length, 1, 'keep the verification outline entry ' + entry);
  const start = starts[0].at;
  const end = headings.find(h => h.at > start)?.at;
  assert(end, 'the examples section needs an end');

  const table = lines.findIndex(isTable);
  const target = headings.filter(h => h.at < table).at(-1);
  assert(target, 'the guide link must lead to the table');
  const id = slug(target.label);
  const targets = headings.filter(h => slug(h.label) === id).length;
  const text = lines.join('\n');
  const offset = lines.slice(0, start).reduce((size, line) => size + line.length + 1, 0);
  const words = withoutComments(page).replace(/\]\([^)\n]*\)|<[^>\n]+>/g, blank);
  const uses = [...words.matchAll(/\b(?:LIGHT|HIGH|TOP)\b/g)].map(m => m.index);
  const prose = text.replace(/`+[^`\n]*`+/g, blank);
  const links = [...prose.matchAll(/(?<![!\\])\[([^\]\n]+)\]\(#([a-z0-9-]+)\)/g)]
    .filter(m => m[1].trim() && m[2] === id).map(m => m.index);
  assert(guideAtEntry({ starts: [0, offset], uses, links, targets }),
    'link to the verdict guide before first use from both entry points');
  return page.split('\n').slice(start, end).join('\n');
}

const isTable = line => /^\| *Identity \/ time *\|/i.test(plain(line));
const cells = row => row.trim().slice(1, -1).split('|').map(plain);
export function tableCases(page) {
  const lines = visibleLines(page);
  assert.equal(lines.filter(isTable).length, 1, 'expected one visible verdict table');
  const at = lines.findIndex(isTable);
  const times = cells(lines[at]).slice(1);
  const dividers = cells(lines[at + 1]);
  assert(dividers.length === times.length + 1 && dividers.every(s => /^:?-+:?$/.test(s)),
    'the verdict table needs a Markdown separator');
  const cases = [];
  for (const line of lines.slice(at + 2)) {
    if (!line.trim()) break;
    assert.match(line.trim(), /^\|.*\|$/, 'unexpected row in the verdict table');
    const [identity, ...values] = cells(line);
    assert.equal(values.length, times.length, 'each identity needs one outcome per time strength');
    values.forEach((value, i) => {
      assert.match(value, /^VALID:[A-Z]+$/);
      cases.push([identity, times[i], value.slice(6)]);
    });
  }
  return cases;
}

function checkLegend(text) {
  const legends = [...text.matchAll(/\b(identity|time) \+ (identity|time)\b/gi)];
  assert.deepEqual(legends.map(m => m[0].toLowerCase()), ['identity + time'], 'wrong evidence axes');
}

function labelledPairs(tier, facts, lines) {
  const pairs = lines.map(line => {
    assert.match(line, /^[a-z-]+ \+ [a-z-]+$/);
    return line.split(' + ');
  });
  assert.deepEqual(facts, commonEvidence({ pairs }), 'summary disagrees with displayed evidence');
  return pairs.map(pair => [...pair, tier]);
}

export function descriptionCases(description) {
  checkLegend(description);
  const claims = [...description.matchAll(/\bVALID:([A-Z]+) \(([^)]+)\) for ([^.]+)\./g)];
  assert.equal(claims.length, 3, 'expected three verdicts in the description');
  assert.equal(new Set(claims.map(m => m[1])).size, 3);
  assert.equal((description.match(/\bVALID:/g) ?? []).length, claims.length);
  return claims.flatMap(([, tier, facts, list]) => labelledPairs(tier, facts.split(', '), list.split(' or ')));
}

export function observationCases(intro) {
  const lines = visibleLines(intro);
  const example = lines.find(line => line.includes('[Noosphere observation]'));
  const condition = lines.find(line => line.includes('`VALID:TOP`'));
  assert.match(example, /`VALID:HIGH` when /, 'conditional HIGH example');
  assert.match(condition, /requires both .+ and /, 'TOP needs both kinds of evidence');
  return [example, condition].map(line => {
    const field = pattern => {
      const matches = [...line.matchAll(pattern)];
      assert.equal(matches.length, 1, 'one value per evidence field');
      return matches[0][1];
    };
    return [field(/`identity: ([a-z-]+)`/g), field(/`time: ([a-z-]+)`/g), field(/`VALID:([A-Z]+)`/g)];
  });
}

// A correct phrase under the wrong chip is a wrong claim. Locate text by its
// coordinates inside the card, independently of the order of the SVG elements.
export function cardCases(svg) {
  const text = [...svg.matchAll(/<text x="([\d.]+)" y="([\d.]+)"[^>]*>([^<]+)<\/text>/g)];
  const cards = [...svg.matchAll(/<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="([\d.]+)" class="tier-card"/g)];
  assert.equal(cards.length, 3, 'expected three visible verdict cards');
  checkLegend(text.map(m => m[3]).join(' '));
  return cards.flatMap(rect => {
    const [x, y, width, height] = rect.slice(1).map(Number);
    const inside = text.filter(([, a, b]) => a > x && a < x + width && b > y && b < y + height);
    const labels = inside.map(m => m[3]);
    const chips = labels.filter(s => /^VALID:[A-Z]+$/.test(s));
    assert.equal(chips.length, 1, 'each card needs one verdict');
    const facts = inside.filter(m => m[0].includes('class="tier-facts"')).flatMap(m => m[3].split(' · '));
    return labelledPairs(chips[0].slice(6), facts, labels.filter(s => s.includes(' + ')));
  });
}

export function checkVerdicts(expected, observed, source) {
  assert(verdictCoverage({ expected, observed }), source + ' disagrees with the independent verdict cases');
}
