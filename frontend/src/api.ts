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
  status: "new" | "triaged" | "confirmed" | "false_positive";
  triage: Triage | null;
}

export interface BaselineInfo {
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
  baseline?: BaselineInfo;
}

export interface KbDoc {
  id: string;
  title: string;
  source: string;
  text: string;
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail ?? `${res.status} ${res.statusText}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => call<Health>("/api/health"),
  alerts: () => call<Alert[]>("/api/alerts"),
  loadSample: () => call<{ new_alerts: number }>("/api/ingest/sample", { method: "POST" }),
  upload: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return call<{ new_alerts: number }>("/api/ingest", { method: "POST", body: form });
  },
  clear: () => call("/api/alerts", { method: "DELETE" }),
  learnBaseline: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return call<BaselineInfo>("/api/baseline", { method: "POST", body: form });
  },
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
