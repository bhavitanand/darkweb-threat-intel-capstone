import { describe, expect, it } from 'vitest';
import { MAX_DRAWN, buildGroups, radialLayout, trimGroup } from './graph';
import { describeSpec, isEmptySpec } from './rules';
import { hostOf } from './lib';
import type { GraphLink, GraphNode, RuleSpec } from './types';

const item = (id: string, score = 50): GraphNode => ({ id: `item:${id}`, kind: 'item', label: id, score });
const clue = (id: string, kind: GraphNode['kind'] = 'btc'): GraphNode => ({ id, kind, label: id });
const link = (a: string, b: string): GraphLink => ({ source: `item:${a}`, target: b, rel: 'mentions' });

describe('buildGroups', () => {
  it('keeps only alerts that share a clue, and drops clues that belong to one alert', () => {
    const nodes = [item('a', 90), item('b'), item('c'), clue('btc:1'), clue('org:x', 'org'), clue('org:y', 'org')];
    const links = [link('a', 'btc:1'), link('b', 'btc:1'), link('a', 'org:x'), link('c', 'org:y')];
    const groups = buildGroups(nodes, links);
    expect(groups).toHaveLength(1);
    expect(groups[0].nodes.map((n) => n.id).sort()).toEqual(['btc:1', 'item:a', 'item:b']);
    expect(groups[0].items).toBe(2);
    expect(groups[0].shared.map((s) => s.id)).toEqual(['btc:1']);
  });

  it('can be narrowed to groups around chosen alerts, and puts the most serious group first', () => {
    const nodes = [item('a', 30), item('b', 30), item('c', 95), item('d', 20), clue('btc:1'), clue('btc:2')];
    const links = [link('a', 'btc:1'), link('b', 'btc:1'), link('c', 'btc:2'), link('d', 'btc:2')];
    expect(buildGroups(nodes, links).map((g) => g.maxScore)).toEqual([95, 30]);
    const mine = buildGroups(nodes, links, [], { keep: (id) => id === 'a' });
    expect(mine).toHaveLength(1);
    expect(mine[0].nodes.some((n) => n.id === 'item:a')).toBe(true);
  });

  it('adds links by meaning, and each kind of link can be switched off', () => {
    const nodes = [item('a', 80), item('b'), item('c'), item('d'), clue('btc:1')];
    const links = [link('a', 'btc:1'), link('b', 'btc:1')];
    const similar = [{ source: 'item:c', target: 'item:d', score: 0.7, shared: ['phishing'] }, { source: 'item:c', target: 'item:gone', score: 0.9, shared: [] }];
    const both = buildGroups(nodes, links, similar);
    expect(both).toHaveLength(2);
    expect(both[1].themes).toEqual(['phishing']);
    expect(both[1].similar).toHaveLength(1);
    expect(buildGroups(nodes, links, similar, { meaning: false })).toHaveLength(1);
    expect(buildGroups(nodes, links, similar, { shared: false }).map((g) => g.themes)).toEqual([['phishing']]);
    expect(buildGroups(nodes, links, similar, { shared: false, meaning: false })).toEqual([]);
    expect(buildGroups([], [])).toEqual([]);
  });
});

describe('keeping the map readable', () => {
  const alike = (a: string, b: string, score = 0.9) => ({ source: `item:${a}`, target: `item:${b}`, score, shared: ['ransomware'] });

  it('never lets similarity weld two clue groups together', () => {
    const nodes = [item('a'), item('b'), item('c'), item('d'), item('e'), clue('btc:1'), clue('btc:2')];
    const links = [link('a', 'btc:1'), link('b', 'btc:1'), link('c', 'btc:2'), link('d', 'btc:2')];
    const groups = buildGroups(nodes, links, [alike('a', 'c'), alike('e', 'a', 0.8), alike('e', 'c', 0.7)]);
    expect(groups.map((g) => g.items).sort()).toEqual([2, 3]);
    expect(groups.flatMap((g) => g.similar)).toHaveLength(1);
  });

  it('caps a chain of look-alikes', () => {
    const nodes = Array.from({ length: 40 }, (_, i) => item(String(i)));
    const chain = Array.from({ length: 39 }, (_, i) => alike(String(i), String(i + 1)));
    for (const g of buildGroups(nodes, [], chain)) expect(g.items).toBeLessThanOrEqual(12);
  });

  it('draws only the most serious alerts of a very large group', () => {
    const nodes = Array.from({ length: 80 }, (_, i) => item(String(i), i)).concat(clue('actor:x', 'actor'));
    const [group] = buildGroups(nodes, Array.from({ length: 80 }, (_, i) => link(String(i), 'actor:x')));
    const drawn = trimGroup(group);
    expect(group.items).toBe(80);
    expect(drawn.nodes.filter((n) => n.kind === 'item')).toHaveLength(MAX_DRAWN);
    expect(Math.min(...drawn.nodes.filter((n) => n.kind === 'item').map((n) => n.score!))).toBe(80 - MAX_DRAWN);
    expect(radialLayout(drawn).at.size).toBe(MAX_DRAWN + 1);
  });
});

describe('radialLayout', () => {
  it('puts the shared clue in the middle and never stacks two nodes', () => {
    const nodes = Array.from({ length: 30 }, (_, i) => item(String(i))).concat(clue('btc:1'));
    const links = Array.from({ length: 30 }, (_, i) => link(String(i), 'btc:1'));
    const [group] = buildGroups(nodes, links);
    const { at, radius } = radialLayout(group);
    expect(at.size).toBe(31);
    expect(at.get('btc:1')).toEqual({ x: 0, y: 0 });
    const points = [...at.values()];
    for (let i = 0; i < points.length; i++) {
      expect(Math.hypot(points[i].x, points[i].y)).toBeLessThan(radius);
      for (let j = i + 1; j < points.length; j++) expect(Math.hypot(points[i].x - points[j].x, points[i].y - points[j].y)).toBeGreaterThan(40);
    }
  });
});

const spec = (s: Partial<RuleSpec>): RuleSpec => ({
  products: [], keywords: [], attacks: [], categories: [], cves: [], domains: [], emails: [], min_severity: 'medium', ...s,
});

describe('describeSpec', () => {
  it('says the rule in one sentence, like the server', () => {
    expect(describeSpec(spec({ products: ['wordpress', 'php'], attacks: ['rce'] })))
      .toBe('Alert on remote code execution about wordpress or php, rated Medium or worse.');
    expect(describeSpec(spec({ categories: ['credential_dump'], domains: ['acme.com'], min_severity: 'critical' })))
      .toBe('Alert on leaked logins or data that also mentions acme.com, rated Critical.');
    expect(describeSpec(spec({ cves: ['CVE-2024-4577'], min_severity: 'low' }))).toBe('Alert on anything that mentions CVE-2024-4577, of any severity.');
  });

  it('knows when there is nothing to look for', () => {
    expect(isEmptySpec(spec({}))).toBe(true);
    expect(isEmptySpec(spec({ keywords: ['bank'] }))).toBe(false);
  });
});

describe('hostOf', () => {
  it('names the site of an original report', () => {
    expect(hostOf('https://www.bleepingcomputer.com/news/x')).toBe('bleepingcomputer.com');
    expect(hostOf('not a url', 'rss')).toBe('rss');
  });
});
