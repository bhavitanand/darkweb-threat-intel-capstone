import { useMemo, useState } from 'react';
import { ArrowLeft } from 'lucide-react';
import { api } from '../api';
import { useToken } from '../auth';
import { useAsync } from '../hooks';
import { SEVERITY_META, SEVERITY_ORDER, TONE_HEX, iocLabel, severityFromScore, severityMeta } from '../lib';
import { alertPath } from '../store';
import { MAX_DRAWN, buildGroups, radialLayout, trimGroup } from '../graph';
import type { Group } from '../graph';
import type { GraphNode } from '../types';
import { Empty, ErrorBox, Loading, PageHead, Section } from '../components/ui';
import SourceCredit from '../components/SourceCredit';

const CLUE_COLOR: Record<string, string> = {
  actor: '#1b1a17', org: '#756f63', btc: '#ffb020', eth: '#ffb020', xmr: '#ffb020', trx: '#ffb020',
  email: '#2c4a6e', domain: '#2c4a6e', ipv4: '#4f6b4a', sha256: '#c5b99f', md5: '#c5b99f', onion: '#6b3f7a', cve: '#b3261e',
};
const PAGE = 9;
const itemColor = (score?: number) => TONE_HEX[severityMeta(severityFromScore(score ?? 0)).tone];
const short = (s: string, n = 22) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const clueText = (n: GraphNode) => n.id.replace(/^[a-z0-9]+:/, '');

/** One line that says what holds a group together. */
function groupTitle(g: Group): string {
  if (g.shared.length) return short(clueText(g.shared[0]), 32);
  return g.themes.length ? `Similar: ${g.themes.join(', ')}` : 'Similar alerts';
}

function groupHint(g: Group): string {
  const by: string[] = [];
  if (g.shared.length) by.push(`same ${iocLabel(g.shared[0].kind).toLowerCase()}`);
  if (g.similar.length) by.push('similar meaning');
  return `${g.items} alerts · ${by.join(' and ')}`;
}

/** Alerts numbered most serious first, so the picture and the list beside it can be matched without crowding labels. */
function numbered(g: Group): Map<string, number> {
  const items = g.nodes.filter((n) => n.kind === 'item').sort((a, b) => (b.score ?? 0) - (a.score ?? 0) || a.id.localeCompare(b.id));
  return new Map(items.map((n, i) => [n.id, i + 1]));
}

interface PictureProps {
  group: Group;
  label: string;
  detail?: boolean;
  focus?: string | null;
  onFocus?: (id: string | null) => void;
}

function Picture({ group: whole, label, detail = false, focus = null, onFocus }: PictureProps) {
  const group = useMemo(() => trimGroup(whole), [whole]);
  const { at, radius } = useMemo(() => radialLayout(group), [group]);
  const numbers = useMemo(() => numbered(group), [group]);
  const edges = [...group.links.map((l) => ({ ...l, meaning: false })), ...group.similar.map((l) => ({ source: l.source, target: l.target, meaning: true }))];
  const near = new Set(focus ? edges.flatMap((e) => (e.source === focus ? [e.target] : e.target === focus ? [e.source] : [])) : []);
  // Clue names hang under their node, so the large view needs room at the sides and the bottom.
  const side = radius + (detail ? 70 : 0);
  return (
    <svg viewBox={`${-side} ${-radius} ${side * 2} ${radius * 2 + (detail ? 14 : 0)}`} role={detail ? 'group' : 'img'} aria-label={label}
      className={detail ? 'g-detail' : 'g-mini'}>
      {edges.map((e, i) => {
        const a = at.get(e.source), b = at.get(e.target);
        if (!a || !b) return null;
        const on = focus !== null && (e.source === focus || e.target === focus);
        return <line key={i} className={`g-link${e.meaning ? ' meaning' : ''}${on ? ' on' : ''}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} />;
      })}
      {group.nodes.map((n) => {
        const p = at.get(n.id);
        if (!p) return null;
        const item = n.kind === 'item';
        const dim = focus !== null && n.id !== focus && !near.has(n.id);
        const shape = item
          ? <circle cx={p.x} cy={p.y} r={14} fill={itemColor(n.score)} stroke="#1b1a17" strokeWidth={1.4} />
          : <rect x={p.x - 8} y={p.y - 8} width={16} height={16} rx="2" transform={`rotate(45 ${p.x} ${p.y})`} fill={CLUE_COLOR[n.kind] ?? '#756f63'} stroke="#1b1a17" strokeWidth={1.2} />;
        return (
          <g key={n.id} className="g-node" opacity={dim ? 0.2 : 1} onMouseEnter={() => onFocus?.(n.id)} onMouseLeave={() => onFocus?.(null)}
            onClick={detail && item ? () => { window.location.hash = alertPath(n.id.replace(/^item:/, '')); } : undefined}>
            {detail && <title>{item ? `Alert ${numbers.get(n.id)}: ${n.label}` : `${iocLabel(n.kind)}: ${clueText(n)}`}</title>}
            {shape}
            {detail && item && <text className="g-num" x={p.x} y={p.y + 4}>{numbers.get(n.id)}</text>}
            {detail && !item && <text className="g-label" x={p.x} y={p.y + 26} textAnchor="middle">{short(clueText(n), 26)}</text>}
          </g>
        );
      })}
    </svg>
  );
}

function Detail({ group, titleOf, onClose }: { group: Group; titleOf: (id: string) => string; onClose: () => void }) {
  const [focus, setFocus] = useState<string | null>(null);
  const numbers = numbered(group);
  const nodeById = new Map(group.nodes.map((n) => [n.id, n]));
  /** Why this alert is in the group, in words. */
  const reasons = (id: string): string[] => {
    const clues = group.links.flatMap((l) => (l.source === id ? [l.target] : l.target === id ? [l.source] : []))
      .map((c) => nodeById.get(c)).filter((n): n is GraphNode => Boolean(n))
      .map((n) => `Same ${iocLabel(n.kind).toLowerCase()}: ${short(clueText(n), 40)}`);
    const like = group.similar.flatMap((l) => (l.source === id ? [[l.target, l] as const] : l.target === id ? [[l.source, l] as const] : []))
      .map(([other, l]) => `Similar to ${numbers.get(other)} (${Math.round(l.score * 100)}%): ${l.shared.slice(0, 3).join(', ')}`);
    return [...clues, ...like];
  };
  return (
    <div className="stack">
      <div className="row">
        <button className="btn btn-ghost btn-sm" onClick={onClose}><ArrowLeft size={14} aria-hidden="true" /> All groups</button>
        <h2>{groupTitle(group)}</h2>
        <span className="muted">{groupHint(group)}</span>
      </div>
      <div className="split">
        <div className="graph-wrap">
          {group.items > MAX_DRAWN && <p className="muted g-note">The map shows the {MAX_DRAWN} most serious of {group.items} alerts. All of them are in the list.</p>}
          <Picture group={group} detail focus={focus} onFocus={setFocus} label={`Map of ${groupTitle(group)}. The same information is listed beside it.`} />
        </div>
        <Section title="Alerts in this group" hint="Numbers match the map. A link is a hint to check, not proof.">
          <ol className="g-list">
            {[...numbers.entries()].map(([id, n]) => (
              <li key={id} className={focus === id ? 'on' : undefined} onMouseEnter={() => setFocus(id)} onMouseLeave={() => setFocus(null)}>
                <span className="g-badge" style={{ background: itemColor(nodeById.get(id)?.score) }}>{n}</span>
                <div>
                  <a href={`#${alertPath(id.replace(/^item:/, ''))}`} onFocus={() => setFocus(id)} onBlur={() => setFocus(null)}>{short(titleOf(id), 80)}</a>
                  {reasons(id).slice(0, 4).map((r) => <div key={r} className="muted g-why">{r}</div>)}
                </div>
              </li>
            ))}
          </ol>
        </Section>
      </div>
    </div>
  );
}

export default function Graph() {
  const signedIn = Boolean(useToken());
  const graph = useAsync(api.graph);
  const alerts = useAsync(() => api.alerts({ limit: 2000 }).then((p) => p.rows));
  const mine = useAsync(() => (signedIn ? api.workspaceAlerts() : Promise.resolve([])), [signedIn]);
  const [scope, setScope] = useState<'mine' | 'all'>(signedIn ? 'mine' : 'all');
  const [shared, setShared] = useState(true);
  const [meaning, setMeaning] = useState(true);
  const [shown, setShown] = useState(PAGE);
  const [open, setOpen] = useState<string | null>(null);

  const mineIds = useMemo(() => new Set((mine.data ?? []).map((a) => a.item_id)), [mine.data]);
  const useMine = signedIn && scope === 'mine';
  const groups = useMemo(
    () => (graph.data
      ? buildGroups(graph.data.graph.nodes, graph.data.graph.links, graph.data.similar ?? [], { shared, meaning, keep: useMine ? (id) => mineIds.has(id) : undefined })
      : []),
    [graph.data, shared, meaning, useMine, mineIds],
  );
  const titles = useMemo(() => new Map((alerts.data ?? []).map((a) => [a.item_id, a.title])), [alerts.data]);
  const fallback = useMemo(() => new Map((graph.data?.graph.nodes ?? []).map((n) => [n.id, n.label])), [graph.data]);
  const titleOf = (id: string) => titles.get(id.replace(/^item:/, '')) || fallback.get(id) || id;
  // A group is remembered by one of its members, so changing a filter cannot silently open a different group.
  const current = open ? groups.find((g) => g.nodes.some((n) => n.id === open)) : undefined;

  const toggle = (on: boolean, set: (v: boolean) => void, text: string) => (
    <button className="pill" aria-pressed={on} onClick={() => { set(!on); setShown(PAGE); }}>{text}</button>
  );

  return (
    <>
      <PageHead
        title="Connections"
        sub="Alerts that belong together: they share a wallet, email, address, file or poster, or they talk about the same thing in different words."
        actions={signedIn ? (
          <div className="pills" role="group" aria-label="Which connections">
            <button className="pill" aria-pressed={scope === 'mine'} onClick={() => { setScope('mine'); setOpen(null); }}>Around my alerts</button>
            <button className="pill" aria-pressed={scope === 'all'} onClick={() => { setScope('all'); setOpen(null); }}>Everything</button>
          </div>
        ) : undefined}
      />
      {graph.loading && !graph.data && <Loading what="the connections" slow={graph.slow} />}
      {graph.error && <ErrorBox message={graph.error} onRetry={graph.reload} />}
      {graph.data && (
        <div className="stack">
          <div className="row g-filters">
            <div className="pills" role="group" aria-label="Which kinds of link">
              {toggle(shared, setShared, 'Shared clues')}
              {toggle(meaning, setMeaning, 'Similar meaning')}
            </div>
            <span className="muted" aria-live="polite">{groups.length} group{groups.length === 1 ? '' : 's'}, most serious first</span>
          </div>

          {current ? (
            <Detail group={current} titleOf={titleOf} onClose={() => setOpen(null)} />
          ) : groups.length === 0 ? (
            <Empty title={!shared && !meaning ? 'Both kinds of link are switched off' : useMine ? 'None of your alerts connect to another' : 'No two alerts connect right now'}>
              {!shared && !meaning ? 'Switch one on above.' : useMine ? 'That usually means each match is a separate event. Switch to Everything to see all connected groups.' : 'Groups appear here when two alerts share a clue or talk about the same thing.'}
            </Empty>
          ) : (
            <>
              <div className="g-cards">
                {groups.slice(0, shown).map((g) => (
                  <button key={g.id} className="card g-card" onClick={() => setOpen(g.nodes.find((n) => n.kind === 'item')!.id)}>
                    <Picture group={g} label="" />
                    <span className="g-card-title">{groupTitle(g)}</span>
                    <span className="muted g-card-hint">{groupHint(g)}</span>
                    <span className="g-card-top mono" style={{ color: itemColor(g.maxScore) }}>top {g.maxScore}</span>
                  </button>
                ))}
              </div>
              {groups.length > shown && (
                <div><button className="btn btn-ghost" onClick={() => setShown(shown + PAGE)}>Show {Math.min(PAGE, groups.length - shown)} more</button></div>
              )}
            </>
          )}

          <div className="kinds" aria-label="Legend">
            {SEVERITY_ORDER.map((s) => <span key={s} style={{ ['--c' as string]: TONE_HEX[SEVERITY_META[s].tone] }}>Alert, {SEVERITY_META[s].label.toLowerCase()}</span>)}
            <span className="sq" style={{ ['--c' as string]: '#ffb020' }}>Wallet</span>
            <span className="sq" style={{ ['--c' as string]: '#2c4a6e' }}>Domain or email</span>
            <span className="sq" style={{ ['--c' as string]: '#1b1a17' }}>Poster</span>
            <span className="muted">Solid line: shared clue. Dashed line: similar meaning.</span>
          </div>

          <Section title="Possibly the same operator" hint="Different poster names that used the same wallet, email, address or file.">
            {graph.data.linked_actors.length ? (
              <ul className="list-rows">
                {graph.data.linked_actors.map((l, i) => (
                  <li key={i} style={{ display: 'block' }}>
                    <strong>{l.actors.map((a) => a.replace(/^actor:/, '')).join(' and ')}</strong>
                    <div className="muted" style={{ fontSize: 13 }}>Both used the same {iocLabel(l.type).toLowerCase()}: <code className="mono">{l.shared.replace(/^[a-z0-9]+:/, '')}</code></div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted" style={{ fontSize: 13.5 }}>No two posters share a clue in the current data.</p>
            )}
          </Section>
          <SourceCredit alerts={alerts.data ?? []} />
        </div>
      )}
    </>
  );
}
