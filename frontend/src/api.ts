export type Severity = "low" | "medium" | "high" | "critical";

export interface GuardFinding {
  check: string;
  owasp_llm: string;
  detail: string;
  blocked: boolean;
}

export interface Citation {
  id: string;
  title: string;
  source: string;
}

export interface Triage {
  summary: string;
  severity: Severity;
  owasp_category: string;
  attack_techniques: string[];
  confidence: "low" | "medium" | "high";
  likely_true_positive: boolean;
  recommended_actions: string[];
  citations: Citation[];
  provider: string;
  model: string;
  guard_findings: GuardFinding[];
  latency_ms: number;
}

export interface Alert {
  id: string;
  rule_id: string;
  needs_review: boolean; // a noisy rule's alert waiting for an analyst (never notifies)
  title: string;
  owasp: string;
  attack: string[];
  severity: Severity;
  src_ip: string;
  first_seen: string | null;
  last_seen: string | null;
  count: number;
  evidence: string[];
  statuses: number[];
  guard_findings: GuardFinding[];
  details?: string[];
  status: "new" | "triaged" | "confirmed" | "false_positive" | "resolved";
  triage: Triage | null;
  site_id?: string | null;
}

export interface BaselineInfo {
  site_id?: string;
  learned: boolean;
  requests?: number;
  paths?: number;
  parameters?: number;
  judged_parameters?: number;
  learned_at?: string | null;
  used?: number;
  skipped?: number;
}

export interface Health {
  provider: { name: string; model: string; available?: boolean };
  knowledge_base: { documents: number; retrieval: string; integrity_problems: string[] };
  database?: { backend: string; ok: boolean };
}

export type Role = "admin" | "owner" | "demo";

export interface Me {
  username: string;
  role: Role;
}

export interface Site {
  id: string;
  owner_id: string | null;
  name: string;
  is_demo: boolean;
  key_prefix: string | null;
  created_at: string;
  last_seen_at: string | null;
  lines_received: number;
  dropped_lines: number;
  agent_version: string | null;
  baseline_state: "learning" | "active";
  learned_requests: number;
  writable: boolean;
}

export interface UserRow {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
}

export interface KbDoc {
  id: string;
  title: string;
  source: string;
  text: string;
}

/** Thrown on 401: the session is missing or expired, so the app shows the login screen. */
export class AuthError extends Error {}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("X-Requested-With", "threatlens"); // the API refuses state-changing requests without it (CSRF)
  const res = await fetch(path, { ...init, headers, credentials: "same-origin" });
  if (res.status === 401 && !path.startsWith("/api/auth/login")) throw new AuthError("Login required");
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail ?? `${res.status} ${res.statusText}`);
  }
  return res.json() as Promise<T>;
}

const json = (method: string, body: unknown): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});
const site = (siteId: string | null) => (siteId ? `?site_id=${encodeURIComponent(siteId)}` : "");

/** Server-Sent Events of alert.created / alert.updated / site.seen for the sites this user may see. */
export const streamUrl = (siteId: string | null) => `/api/stream${site(siteId)}`;

export interface SiteSeen {
  site_id: string;
  last_seen_at: string | null;
  lines_received: number;
  dropped_lines: number;
  agent_version: string | null;
}
const upload = (file: File): RequestInit => {
  const form = new FormData();
  form.append("file", file);
  return { method: "POST", body: form };
};

export type NotifyKind = "discord" | "slack" | "email";
export interface NotifySettings {
  channels: { kind: NotifyKind; masked: string; created_at: string | null }[];
  email_available: boolean;
  secret_key_set: boolean;
  env_defaults?: NotifyKind[];
}

export interface StatusSite {
  id: string; name: string; owner: string | null; is_demo: boolean; has_key: boolean;
  last_seen_at: string | null; lines_received: number; lines_per_min: number; dropped_lines: number;
  agent_version: string | null; baseline_state: string; silent: boolean;
}
export interface SystemStatus {
  sites: StatusSite[];
  notifications: { queue: number; sent_24h: number; failed_24h: number };
  database: { backend: string; bytes: number | null; quota_bytes: number; warning: boolean };
  cleanup: { ran_at: string; deleted: Record<string, number>; storage_warning: boolean } | null;
  streams: number;
}

export const api = {
  status: () => call<SystemStatus>("/api/status"),
  alert: (id: string) => call<Alert & { notify: string | null }>(`/api/alerts/${encodeURIComponent(id)}`),
  notify: () => call<NotifySettings>("/api/notify"),
  setChannel: (kind: NotifyKind, target: string) => call<NotifySettings>(`/api/notify/${kind}`, json("PUT", { target })),
  deleteChannel: (kind: NotifyKind) => call<NotifySettings>(`/api/notify/${kind}`, { method: "DELETE" }),
  testChannel: (kind: NotifyKind) => call<{ ok: boolean; error?: string }>(`/api/notify/${kind}/test`, { method: "POST" }),
  health: () => call<Health>("/api/health"),
  authConfig: () => call<{ demo: { username: string; password: string } | null }>("/api/auth/config"),
  login: (username: string, password: string) => call<Me>("/api/auth/login", json("POST", { username, password })),
  logout: () => call("/api/auth/logout", { method: "POST" }),
  me: () => call<Me>("/api/auth/me"),
  sites: () => call<Site[]>("/api/sites"),
  createSite: (name: string) => call<{ site: Site; key: string }>("/api/sites", json("POST", { name })),
  rotateKey: (id: string) => call<{ key: string }>(`/api/sites/${id}/rotate-key`, { method: "POST" }),
  revokeKey: (id: string) => call<Site>(`/api/sites/${id}/revoke-key`, { method: "POST" }),
  relearn: (id: string) => call<Site>(`/api/sites/${id}/relearn`, { method: "POST" }),
  users: () => call<UserRow[]>("/api/users"),
  createUser: (username: string, password: string, role: "owner" | "admin") =>
    call<UserRow>("/api/users", json("POST", { username, password, role })),
  setDisabled: (id: string, disabled: boolean) =>
    call<UserRow>(`/api/users/${id}/${disabled ? "disable" : "enable"}`, { method: "POST" }),
  alerts: (siteId: string | null) => call<Alert[]>(`/api/alerts${site(siteId)}`),
  baseline: (siteId: string | null) => call<BaselineInfo>(`/api/baseline${site(siteId)}`),
  loadSample: (siteId: string | null) => call<{ new_alerts: number }>(`/api/ingest/sample${site(siteId)}`, { method: "POST" }),
  upload: (siteId: string | null, file: File) => call<{ new_alerts: number }>(`/api/ingest${site(siteId)}`, upload(file)),
  clear: (siteId: string) => call(`/api/alerts${site(siteId)}`, { method: "DELETE" }),
  learnBaseline: (siteId: string | null, file: File) => call<BaselineInfo>(`/api/baseline${site(siteId)}`, upload(file)),
  triage: (id: string) => call<Alert>(`/api/alerts/${id}/triage`, { method: "POST" }),
  decide: (id: string, decision: "confirmed" | "false_positive") =>
    call<Alert>(`/api/alerts/${id}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision }),
    }),
  doc: (id: string) => call<KbDoc>(`/api/kb/${encodeURIComponent(id)}`),
  metrics: () => call<Metrics>("/api/metrics"),
};

export interface Metrics {
  available: boolean;
  generated_at?: string;
  detection?: {
    cases: number;
    precision: number;
    recall: number;
    f1: number;
    per_rule: Record<string, { precision: number; recall: number; f1: number }>;
  };
  retrieval?: Record<string, { queries?: number; "hit@3"?: number; "mrr@5"?: number; error?: string }>;
  injection_guard?: { attack_strings: number; benign_strings: number; detection_rate: number; false_positive_rate: number };
  external?: External;
  ml?: MlResults;
}

export interface PayloadRecall {
  payloads: number;
  recall: number;
  payloads_excluding_probes: number;
  recall_excluding_probes: number;
}

export interface CsicMode {
  false_positive_rate: number;
  false_positives: number;
  detection_rate: number;
  precision: number;
  normal_requests_with_credentials_in_url: number;
}

export interface External {
  generated_at: string;
  sources: Record<string, string>;
  payload_recall: Record<string, PayloadRecall | string[]>;
  payload_recall_heldout: Record<string, PayloadRecall | string[]>;
  csic2010: { normal_unique: number; anomalous_unique: number; url_only: CsicMode; url_and_body: CsicMode };
}

export interface Scores { tp: number; fp: number; tn: number; fn: number; precision: number; recall: number; f1: number; accuracy: number; specificity: number }

export interface MlResults {
  generated_at: string;
  split: Record<string, number>;
  baseline: { requests: number; parameters: number };
  csic_test: Record<"url_and_body" | "url_only", { rules: Scores; baseline: Scores; rules_plus_baseline: Scores }>;
  heldout_payloads: { recall: { rules: number; baseline: number; rules_plus_baseline: number } };
  supervised_comparison?: { model: string; url_and_body: Scores; url_only: Scores; heldout_payload_recall: number };
}
