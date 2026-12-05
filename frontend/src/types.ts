export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Signal {
  name: string;
  score: number;
  why: string;
  evidence: string;
  full: boolean;
}

export type Iocs = Record<string, string[]>;

export interface Alert {
  item_id: string;
  score: number;
  severity: Severity;
  category: string;
  confidence: number;
  signals: Signal[];
  probs: Record<string, number>;
  source: string;
  kind: string;
  title: string;
  text: string;
  url: string | null;
  seen_at: string | null;
  actor: string | null;
  org: string | null;
  country: string | null;
  iocs: Iocs;
  /** True for the synthetic sample data that ships with the project. */
  demo: boolean;
  /** True when the source's terms forbid re-publishing its text: the API withholds `text` and exports skip it. */
  restricted: boolean;
  /** Detected language of the post; "en" unless something else was recognised. */
  lang?: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  url: string;
}

export interface FeedbackCounts {
  correct: number;
  wrong: number;
}

export interface AlertDetail extends Alert {
  mitre: MitreTechnique[];
  feedback: FeedbackCounts;
  /** English gist of a non-English post, from a word list; empty when there is none. */
  translation?: string;
}

export interface SourceStatus {
  source: string;
  status: 'ok' | 'skipped' | 'error';
  items: number;
  note: string;
}

export interface IngestStatus {
  last: {
    started_at: string;
    finished_at: string;
    mode: 'live' | 'demo';
    items: number;
    alerts: number;
    ok: boolean;
    notified: number;
    pruned: number;
    sources: SourceStatus[];
  } | null;
  auto_ingest_minutes: number;
  live_ready: boolean;
}

export interface Stats {
  alerts: number;
  demo_alerts: number;
  real_alerts: number;
  items: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  ioc_types: Record<string, number>;
  attribution: string;
}

export type NodeKind =
  | 'item' | 'actor' | 'org' | 'btc' | 'eth' | 'xmr' | 'trx'
  | 'email' | 'domain' | 'ipv4' | 'sha256' | 'md5' | 'onion' | 'cve';

export interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  category?: string;
  score?: number;
}

export interface GraphLink {
  source: string;
  target: string;
  rel: string;
}

export interface LinkedActors {
  shared: string;
  type: string;
  actors: string[];
}

export interface Campaign {
  items: string[];
  size: number;
  max_score: number;
  shared: string[];
  risk: number;
}

export interface GraphData {
  graph: { nodes: GraphNode[]; links: GraphLink[] };
  linked_actors: LinkedActors[];
  campaigns: Campaign[];
  similar: SimilarLink[];
}

/** Two alerts that talk about the same thing. */
export interface SimilarLink {
  source: string;
  target: string;
  score: number;
  shared: string[];
}

export interface WatchEntry {
  kind: 'domain' | 'email' | 'product';
  value: string;
}

export interface Analysis {
  category: string;
  confidence: number;
  score: number;
  severity: Severity;
  signals: Signal[];
  iocs: Iocs;
  probs: Record<string, number>;
  exposures: { email?: string }[];
  /** True when the text was longer than the server classifies; indicators were still searched in all of it. */
  truncated?: boolean;
  lang?: string;
  translation?: string;
}

export interface EvalResult {
  n_test: number;
  rules: number;
  ml: number;
  hybrid: number;
  note: string;
}

export interface ApiKeyRecord {
  id: string;
  label: string;
  created_at: string;
  last_used: string;
}

export interface RuleSpec {
  products: string[];
  keywords: string[];
  attacks: string[];
  categories: string[];
  cves: string[];
  domains: string[];
  emails: string[];
  min_severity: Severity;
}

export interface AlertRule {
  id: string;
  prompt: string;
  spec: RuleSpec;
  summary: string;
  labels: { attacks: string[]; categories: string[] };
  created_at: string;
}

export interface ParsedRule {
  spec: RuleSpec;
  summary: string;
  empty: boolean;
}

export interface RuleVocabulary {
  attacks: Record<string, string>;
  categories: Record<string, string>;
  severities: Severity[];
}

export type ConnectorKind = 'slack' | 'discord' | 'teams';

export interface Connector {
  kind: ConnectorKind;
  /** Masked: only the start and end of the address are returned. */
  url: string;
  min_severity: Severity;
  created_at: string;
}

export interface WorkspaceView {
  id: string;
  name: string;
  digest: 'off' | 'daily' | 'weekly';
  notify_min: 'low' | 'medium' | 'high' | 'critical';
  webhook_url: string;
  entries: WatchEntry[];
  api_keys: ApiKeyRecord[];
  email_ready: boolean;
  rules: AlertRule[];
  connectors: Connector[];
  limits: { entries: number; api_keys: number; rules: number };
}

export interface MeResponse {
  email: string;
  workspace: WorkspaceView;
}

export interface WorkspaceAlert {
  item_id: string;
  title: string;
  source: string;
  url: string;
  seen_at: string;
  org: string;
  actor: string;
  category: string;
  severity: Severity;
  score: number;
  demo: boolean;
  restricted: boolean;
  lang?: string;
  text: string;
  matched: string[];
  /** Watchlist entries this item mentions. */
  watch_hits?: string[];
  /** Alert rules this item matches, with the words that matched. */
  rules?: { id: string; prompt: string; evidence: string[] }[];
  reasons: { name: string; why: string }[];
}

export interface Counted {
  name: string;
  count: number;
}

export interface TimelineDay {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface Warning {
  type: 'jump' | 'new_group' | 'top_country';
  key: string;
  text: string;
  this_week: number;
  last_week: number | null;
}

export interface ForecastReady {
  available: true;
  method: string;
  typical_error_per_day: number;
  baseline_error_per_day: number;
  direction: 'increasing' | 'decreasing' | 'steady';
  last_7_days: number;
  next_7_days: number;
  history: { date: string; count: number }[];
  forecast: { date: string; count: number }[];
}

export type Forecast = ForecastReady | { available: false; note: string };

export interface Analytics {
  data: 'real' | 'demo';
  days: number;
  as_of: string;
  first_seen: string | null;
  totals: { threats: number; serious: number; indicator_feed: number; older: number; undated: number };
  timeline: TimelineDay[];
  severity: Record<Severity, number>;
  categories: Counted[];
  sources: Counted[];
  countries: Counted[];
  top_ips: Counted[];
  top_domains: Counted[];
  warnings: { comparable: boolean; note: string; items: Warning[] };
  forecast: { all: Forecast; ransomware: Forecast };
}
