import { useState } from 'react';
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { TrendingDown, TrendingUp, Minus, AlertTriangle, Radar, Globe2 } from 'lucide-react';
import { api } from '../api';
import { useAsync } from '../hooks';
import { SEVERITY_META, SEVERITY_ORDER, TONE_HEX, categoryLabel } from '../lib';
import { shortDate, timelineRows, forecastRows } from '../analytics';
import type { Analytics as Report, Counted, Forecast, Warning } from '../types';
import { Chip, Empty, ErrorBox, Loading, PageHead, Section, StatTile } from '../components/ui';
import SourceCredit from '../components/SourceCredit';

// Validated as a pair for colour-blind separation on the card background (see docs/analytics.md).
const SERIOUS = '#b3261e';
const OTHER = '#4a7fb5';
const INK = '#756f63';
const GRID = '#dcd3c0';
const AXIS = { fontSize: 11, fill: INK };
const TIP = { background: '#fbf8f1', border: '1px solid #c5b99f', borderRadius: 8, fontSize: 12.5 };
const RANGES = [14, 30, 90];

const WARNING_ICON = { jump: AlertTriangle, new_group: Radar, top_country: Globe2 } as const;

function Warnings({ items, note }: { items: Warning[]; note: string }) {
  return (
    <Section title="Early warnings" hint="This week against the week before. A warning needs at least 5 items and twice as many as last week.">
      {note && <p className="muted" role="note">{note}</p>}
      {items.length ? (
        <ul className="list-rows">
          {items.map((w) => {
            const Icon = WARNING_ICON[w.type];
            return (
              <li key={`${w.type}:${w.key}`} className={`warn warn-${w.type}`}>
                <Icon size={17} aria-hidden="true" />
                <span className="grow">{w.text}</span>
              </li>
            );
          })}
        </ul>
      ) : (
        !note && <p className="muted">Nothing jumped this week.</p>
      )}
    </Section>
  );
}

/** A ranked list with bars. Every value is written out, so nothing depends on colour or hovering. */
function Ranked({ rows, label = (s: string) => s, empty, mono = false }: { rows: Counted[]; label?: (s: string) => string; empty: string; mono?: boolean }) {
  if (!rows.length) return <p className="muted">{empty}</p>;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <ul className="rank">
      {rows.map((r) => (
        <li key={r.name}>
          <span className={`rank-name${mono ? ' mono' : ''}`} title={label(r.name)}>{label(r.name)}</span>
          <span className="rank-track" aria-hidden="true"><span style={{ width: `${(r.count / max) * 100}%` }} /></span>
          <span className="mono rank-n">{r.count}</span>
        </li>
      ))}
    </ul>
  );
}

function ForecastCard({ title, f }: { title: string; f: Forecast }) {
  if (!f.available) {
    return <Section title={title}><p className="muted">{f.note}</p></Section>;
  }
  const Icon = f.direction === 'increasing' ? TrendingUp : f.direction === 'decreasing' ? TrendingDown : Minus;
  return (
    <Section title={title} hint={`Method: ${f.method}.`} aside={<Chip tone={f.direction === 'increasing' ? 'orange' : 'muted'}><Icon size={13} aria-hidden="true" /> {f.direction}</Chip>}>
      <p>Last 7 days: <strong>{f.last_7_days}</strong>. Expected in the next 7: <strong>about {f.next_7_days}</strong>.</p>
      <div className="chart" role="img" aria-label={`${title}: ${f.last_7_days} in the last 7 days, about ${f.next_7_days} expected in the next 7.`}>
        <ResponsiveContainer width="100%" height={190}>
          <LineChart data={forecastRows(f)} margin={{ top: 8, right: 8, bottom: 0, left: -24 }}>
            <CartesianGrid stroke={GRID} vertical={false} />
            <XAxis dataKey="date" tickFormatter={shortDate} tick={AXIS} minTickGap={28} />
            <YAxis allowDecimals={false} tick={AXIS} />
            <Tooltip contentStyle={TIP} labelFormatter={(d) => shortDate(String(d))} />
            <Line name="Counted" dataKey="count" stroke={OTHER} strokeWidth={2} dot={false} isAnimationActive={false} />
            <Line name="Expected" dataKey="expected" stroke={OTHER} strokeWidth={2} strokeDasharray="5 4" dot={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <p className="muted" style={{ fontSize: 13 }}>
        Solid: counted. Dashed: expected. When tested on the last 7 days it was off by about {f.typical_error_per_day} a day. A rough guide, not a promise.
      </p>
    </Section>
  );
}

function Dashboard({ r }: { r: Report }) {
  const rows = timelineRows(r.timeline);
  return (
    <div className="stack">
      {r.data === 'demo' && (
        <div className="state state-warn" role="note">
          <div><strong>These figures are made-up sample data</strong><p>There are no real alerts yet, so the charts show the demo samples.</p></div>
        </div>
      )}
      <div className="grid grid-3">
        <StatTile label={`Threats, last ${r.days} days`} value={r.totals.threats} />
        <StatTile label="Critical or high" value={r.totals.serious} tone="danger" />
        <StatTile label="Indicator feed entries" value={r.totals.indicator_feed} hint="Counted apart: not part of the trends" />
      </div>

      <Warnings items={r.warnings.items} note={r.warnings.note} />

      <Section title="Threats over time" hint="By the date the source gives each item.">
        {r.totals.threats ? (
          <>
            <div className="chart-key"><span style={{ ['--c' as string]: SERIOUS }}>Critical or high</span><span style={{ ['--c' as string]: OTHER }}>Medium or low</span></div>
            <div className="chart" role="img" aria-label={`Threats per day over ${r.days} days. The table below lists the numbers.`}>
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: -24 }}>
                  <CartesianGrid stroke={GRID} vertical={false} />
                  <XAxis dataKey="date" tickFormatter={shortDate} tick={AXIS} minTickGap={24} />
                  <YAxis allowDecimals={false} tick={AXIS} />
                  <Tooltip contentStyle={TIP} labelFormatter={(d) => shortDate(String(d))} cursor={{ fill: 'rgba(27,26,23,0.06)' }} />
                  <Bar name="Critical or high" dataKey="serious" stackId="a" fill={SERIOUS} stroke="#fbf8f1" strokeWidth={1} maxBarSize={26} isAnimationActive={false} />
                  <Bar name="Medium or low" dataKey="other" stackId="a" fill={OTHER} stroke="#fbf8f1" strokeWidth={1} maxBarSize={26} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <details>
              <summary>Show the numbers</summary>
              <div className="table-scroll">
                <table className="numbers">
                  <thead><tr><th>Day</th>{SEVERITY_ORDER.map((s) => <th key={s}>{SEVERITY_META[s].label}</th>)}<th>Total</th></tr></thead>
                  <tbody>
                    {r.timeline.filter((d) => d.total).reverse().map((d) => (
                      <tr key={d.date}><td>{d.date}</td>{SEVERITY_ORDER.map((s) => <td key={s}>{d[s]}</td>)}<td>{d.total}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          </>
        ) : (
          <p className="muted">No threats are dated within this period.{r.totals.older ? ` ${r.totals.older} older ones exist: try a longer period.` : ''}</p>
        )}
      </Section>

      <div className="grid grid-2">
        <Section title="How serious">
          <ul className="rank">
            {SEVERITY_ORDER.map((s) => {
              const max = Math.max(1, ...Object.values(r.severity));
              return (
                <li key={s}>
                  <span className="rank-name">{SEVERITY_META[s].label}</span>
                  <span className="rank-track" aria-hidden="true"><span style={{ width: `${(r.severity[s] / max) * 100}%`, background: TONE_HEX[SEVERITY_META[s].tone] }} /></span>
                  <span className="mono rank-n">{r.severity[s]}</span>
                </li>
              );
            })}
          </ul>
        </Section>
        <Section title="Most common kinds"><Ranked rows={r.categories} label={categoryLabel} empty="Nothing in this period." /></Section>
        <Section title="Which sources report most"><Ranked rows={r.sources} empty="Nothing in this period." /></Section>
        <Section title="Countries named" hint="Where the source says the victim is."><Ranked rows={r.countries} empty="No source named a country in this period." /></Section>
        <Section title="IP addresses seen most" hint="Number of items mentioning each."><Ranked rows={r.top_ips} mono empty="No IP addresses in this period." /></Section>
        <Section title="Websites seen most" hint="Shown as text on purpose: do not visit them."><Ranked rows={r.top_domains} mono empty="No websites in this period." /></Section>
      </div>

      <h2>What may come next</h2>
      <div className="grid grid-2">
        <ForecastCard title="All threats" f={r.forecast.all} />
        <ForecastCard title="Ransomware claims" f={r.forecast.ransomware} />
      </div>
    </div>
  );
}

export default function Analytics() {
  const [days, setDays] = useState(30);
  const report = useAsync(() => api.analytics(days), [days]);
  const r = report.data;
  return (
    <>
      <PageHead
        title="Trends"
        sub="Is something getting worse? What DarkLens has collected, counted over time, with early warnings and a short forecast."
        actions={(
          <div className="pills" role="group" aria-label="Period">
            {RANGES.map((d) => <button key={d} className="pill" aria-pressed={days === d} onClick={() => setDays(d)}>{d} days</button>)}
          </div>
        )}
      />
      {report.loading && !r && <Loading what="the trends" slow={report.slow} />}
      {report.error && <ErrorBox message={report.error} onRetry={report.reload} />}
      {r && (r.first_seen || r.totals.indicator_feed ? <Dashboard r={r} /> : <Empty title="Nothing collected yet">Trends appear once items have been collected.</Empty>)}
      {r && <SourceCredit alerts={r.sources.map((s) => ({ source: s.name }))} />}
    </>
  );
}
