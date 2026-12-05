import type { GraphLink, GraphNode, SimilarLink } from './types';

export interface Group {
  id: number;
  nodes: GraphNode[];
  /** Alert-to-clue links (a wallet, address, poster... that two or more alerts mention). */
  links: GraphLink[];
  /** Alert-to-alert links found by meaning. */
  similar: SimilarLink[];
  items: number;
  /** The clues that tie the group together, most connected first. */
  shared: GraphNode[];
  /** What the alerts of a group joined only by meaning have in common. */
  themes: string[];
  maxScore: number;
}

export interface GroupOptions {
  shared?: boolean;
  meaning?: boolean;
  /** Only groups containing an alert for which this is true. */
  keep?: (itemId: string) => boolean;
}

const isItem = (id: string) => id.startsWith('item:');

/** Similarity alone may gather this many alerts; the server caps its own chains the same way. */
const MEANING_GROUP = 12;
/** The most alerts one map draws. More than this stops being readable; the list beside it still has them all. */
export const MAX_DRAWN = 24;

/** Turn the raw graph into what is worth looking at: groups of two or more alerts that share a clue or talk about the
 *  same thing.
 *
 *  The raw graph links every alert to every organisation, poster and indicator it mentions. Almost all of those clues
 *  belong to one alert only, so drawing them all gives a hairball that says nothing. Here a clue is kept only when it
 *  links two or more alerts, alerts with no link at all are dropped, and the most serious group comes first. */
export function buildGroups(nodes: GraphNode[], links: GraphLink[], similar: SimilarLink[] = [], options: GroupOptions = {}): Group[] {
  const { shared = true, meaning = true, keep } = options;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const itemsOf = new Map<string, Set<string>>();
  for (const l of links) {
    const [item, clue] = isItem(l.source) ? [l.source, l.target] : isItem(l.target) ? [l.target, l.source] : [null, null];
    if (!item || !clue || isItem(clue)) continue;
    (itemsOf.get(clue) ?? itemsOf.set(clue, new Set()).get(clue)!).add(item);
  }
  const sharedClues = new Set([...itemsOf.entries()].filter(([, s]) => s.size >= 2).map(([c]) => c));
  const clueLinks = shared ? links.filter((l) => sharedClues.has(l.source) || sharedClues.has(l.target)) : [];
  const meaningLinks = meaning ? similar.filter((l) => byId.has(l.source) && byId.has(l.target)) : [];

  // connected components over both kinds of link
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    if (!parent.has(x)) parent.set(x, x);
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    let c = x;
    while (parent.get(c) !== r) { const n = parent.get(c)!; parent.set(c, r); c = n; }
    return r;
  };
  for (const l of clueLinks) {
    const a = find(l.source), b = find(l.target);
    if (a !== b) parent.set(a, b);
  }
  // Similarity must never weld two clue groups into one blob: it joins loose alerts to each other (a few at a time) or
  // to one clue group, and links inside a group. Strongest first.
  const hasClue = new Set([...parent.keys()].map(find));
  const size = new Map<string, number>();
  for (const id of parent.keys()) size.set(find(id), (size.get(find(id)) ?? 0) + 1);
  for (const l of [...meaningLinks].sort((x, y) => y.score - x.score)) {
    const a = find(l.source), b = find(l.target);
    if (a === b) continue;
    if (hasClue.has(a) && hasClue.has(b)) continue;
    const total = (size.get(a) ?? 1) + (size.get(b) ?? 1);
    if (!hasClue.has(a) && !hasClue.has(b) && total > MEANING_GROUP) continue;
    const [from, into] = hasClue.has(a) ? [b, a] : [a, b];
    parent.set(from, into);
    size.set(into, total);
  }
  const members = new Map<string, string[]>();
  for (const id of [...parent.keys()]) (members.get(find(id)) ?? members.set(find(id), []).get(find(id))!).push(id);

  let comps = [...members.values()]
    .map((ids) => ids.map((id) => byId.get(id)).filter((n): n is GraphNode => Boolean(n)))
    .filter((ns) => ns.filter((n) => n.kind === 'item').length >= 2);
  if (keep) comps = comps.filter((ns) => ns.some((n) => n.kind === 'item' && keep(n.id.replace(/^item:/, ''))));
  const top = (ns: GraphNode[]) => Math.max(...ns.map((n) => n.score ?? 0));
  comps.sort((a, b) => top(b) - top(a) || b.length - a.length);

  return comps.map((ns, i) => {
    const ids = new Set(ns.map((n) => n.id));
    const near = meaningLinks.filter((l) => ids.has(l.source) && ids.has(l.target));
    const themes = new Map<string, number>();
    for (const l of near) for (const word of l.shared) themes.set(word, (themes.get(word) ?? 0) + 1);
    return {
      id: i + 1,
      nodes: ns,
      links: clueLinks.filter((l) => ids.has(l.source) && ids.has(l.target)),
      similar: near,
      items: ns.filter((n) => n.kind === 'item').length,
      shared: ns.filter((n) => sharedClues.has(n.id)).sort((a, b) => itemsOf.get(b.id)!.size - itemsOf.get(a.id)!.size),
      themes: [...themes.entries()].sort((a, b) => b[1] - a[1]).slice(0, 2).map(([w]) => w),
      maxScore: top(ns),
    };
  });
}

/** The part of a group a map draws: its most serious alerts and the clues that still link two things among them. */
export function trimGroup(group: Group, max = MAX_DRAWN): Group {
  if (group.items <= max) return group;
  const items = new Set(group.nodes.filter((n) => n.kind === 'item')
    .sort((a, b) => (b.score ?? 0) - (a.score ?? 0) || a.id.localeCompare(b.id)).slice(0, max).map((n) => n.id));
  const links = group.links.filter((l) => items.has(l.source) || items.has(l.target));
  const clues = new Set(links.flatMap((l) => [l.source, l.target]).filter((id) => !isItem(id)));
  return {
    ...group,
    nodes: group.nodes.filter((n) => items.has(n.id) || clues.has(n.id)),
    links,
    similar: group.similar.filter((l) => items.has(l.source) && items.has(l.target)),
    shared: group.shared.filter((n) => clues.has(n.id)),
  };
}

export interface Point {
  x: number;
  y: number;
}

export interface Layout {
  at: Map<string, Point>;
  /** Half the side of a square, centred on 0,0, that holds every node. */
  radius: number;
}

const GAP = 50; // the least distance between two nodes on one ring
const RING = 78; // the least distance between rings

/** A radial tree: the most connected clue in the middle, what hangs from it on rings around it. Unlike a force layout
 *  it never stacks two nodes on top of each other, and the same group always looks the same. */
export function radialLayout(group: Group): Layout {
  const next = new Map<string, string[]>(group.nodes.map((n) => [n.id, []]));
  for (const l of [...group.links, ...group.similar]) {
    next.get(l.source)?.push(l.target);
    next.get(l.target)?.push(l.source);
  }
  const root = group.shared[0]?.id
    ?? [...group.nodes].sort((a, b) => next.get(b.id)!.length - next.get(a.id)!.length || (b.score ?? 0) - (a.score ?? 0))[0]?.id;
  const at = new Map<string, Point>();
  if (!root) return { at, radius: RING };

  const children = new Map<string, string[]>();
  const depth = new Map<string, number>([[root, 0]]);
  const queue = [root];
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    children.set(id, []);
    for (const other of next.get(id)!) {
      if (depth.has(other)) continue;
      depth.set(other, depth.get(id)! + 1);
      children.get(id)!.push(other);
      queue.push(other);
    }
  }
  const leaves = new Map<string, number>();
  for (let i = queue.length - 1; i >= 0; i--) {
    const kids = children.get(queue[i])!;
    leaves.set(queue[i], kids.length ? kids.reduce((s, k) => s + leaves.get(k)!, 0) : 1);
  }
  // each node gets a slice of the circle in proportion to the leaves below it
  const slice = new Map<string, [number, number]>([[root, [-Math.PI / 2, (Math.PI * 3) / 2]]]);
  for (const id of queue) {
    const [from, to] = slice.get(id)!;
    let cursor = from;
    for (const kid of children.get(id)!) {
      const span = ((to - from) * leaves.get(kid)!) / leaves.get(id)!;
      slice.set(kid, [cursor, cursor + span]);
      cursor += span;
    }
  }
  const deepest = Math.max(...depth.values());
  const ringRadius = [0];
  for (let d = 1; d <= deepest; d++) {
    const angles = queue.filter((id) => depth.get(id) === d).map((id) => (slice.get(id)![0] + slice.get(id)![1]) / 2);
    let tightest = Math.PI * 2;
    for (let i = 0; i < angles.length; i++) {
      const gap = i + 1 < angles.length ? angles[i + 1] - angles[i] : angles[0] + Math.PI * 2 - angles[i];
      if (angles.length > 1) tightest = Math.min(tightest, gap);
    }
    const apart = angles.length > 1 ? GAP / (2 * Math.sin(Math.min(tightest, Math.PI) / 2)) : 0;
    ringRadius.push(Math.max(ringRadius[d - 1] + RING, apart));
  }
  for (const id of queue) {
    const [from, to] = slice.get(id)!;
    const r = ringRadius[depth.get(id)!];
    const angle = (from + to) / 2;
    at.set(id, { x: Math.cos(angle) * r, y: Math.sin(angle) * r });
  }
  return { at, radius: Math.max(ringRadius[deepest], RING) + 40 };
}
