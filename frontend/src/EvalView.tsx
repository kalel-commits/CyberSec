import { useEffect, useState } from "react";
import { api, type External as ExternalResults, type Metrics, type MlResults, type PayloadRecall, type Scores } from "./api";

const pct = (x?: number) => (x === undefined ? "–" : `${Math.round(x * 1000) / 10}%`);

const CATEGORIES: [string, string][] = [["sqli", "SQL injection"], ["xss", "XSS"], ["traversal", "Traversal / LFI"], ["cmdi", "Command injection"]];

function External({ e }: { e: ExternalResults }) {
  const recall = (set: ExternalResults["payload_recall"], cat: string) => set[cat] as PayloadRecall | undefined;
  const c = e.csic2010;
  return (
    <>
      <h2>Real-world datasets</h2>
      <p className="muted">
        Rules were tuned on the dev set only. The held-out set was never looked at while writing rules,
        so it is the fair estimate. Recall excludes bare probe characters such as <code>'</code> or <code>;</code>.
      </p>
      <table>
        <thead><tr><th>Payload recall</th><th>Dev · PayloadsAllTheThings</th><th>Held-out · SecLists</th></tr></thead>
        <tbody>
          {CATEGORIES.map(([key, label]) => {
            const dev = recall(e.payload_recall, key), held = recall(e.payload_recall_heldout, key);
            return (
              <tr key={key}>
                <td>{label}</td>
                <td>{dev ? `${pct(dev.recall_excluding_probes)} of ${dev.payloads_excluding_probes}` : "–"}</td>
                <td>{held ? `${pct(held.recall_excluding_probes)} of ${held.payloads_excluding_probes}` : "–"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <table style={{ marginTop: 16 }}>
        <thead><tr><th>CSIC 2010</th><th>False positives ({c.normal_unique} normal)</th><th>Detected ({c.anomalous_unique} anomalous)</th><th>Precision</th></tr></thead>
        <tbody>
          {(["url_only", "url_and_body"] as const).map((mode) => (
            <tr key={mode}>
              <td>{mode === "url_only" ? "URL only (access log)" : "URL + POST body (WAF view)"}</td>
              <td>{pct(c[mode].false_positive_rate)}</td>
              <td>{pct(c[mode].detection_rate)}</td>
              <td>{pct(c[mode].precision)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted">
        {c.url_only.normal_requests_with_credentials_in_url} normal CSIC requests send a password in the URL; these are reported as
        an A04 hygiene finding, not counted as attacks. Most CSIC anomalies are malformed values or renamed parameters,
        which signatures cannot catch.
      </p>
    </>
  );
}

function Ml({ r }: { r: MlResults }) {
  const row = (label: string, s: Scores) => (
    <tr key={label}><td>{label}</td><td>{pct(s.precision)}</td><td>{pct(s.recall)}</td><td>{pct(s.f1)}</td><td>{s.fp}</td></tr>
  );
  const sup = r.supervised_comparison;
  return (
    <>
      <h2>Learned baseline (ML)</h2>
      <p className="muted">
        Learns each parameter's normal characters, length and values from normal traffic only, then flags requests
        that don't fit. CSIC 2010 split 60/20/20; learned on train, tuned on validation, scored once on the test split
        ({r.split.test_normal} normal, {r.split.test_anomalous} anomalous).
      </p>
      {(["url_and_body", "url_only"] as const).map((mode) => (
        <table key={mode} style={{ marginTop: 12 }}>
          <thead><tr><th>{mode === "url_only" ? "URL only (access log)" : "URL + POST body"}</th><th>Precision</th><th>Recall</th><th>F1</th><th>False positives</th></tr></thead>
          <tbody>
            {row("Rules", r.csic_test[mode].rules)}
            {row("Baseline", r.csic_test[mode].baseline)}
            {row("Rules + baseline", r.csic_test[mode].rules_plus_baseline)}
            {sup && row("Supervised model (comparison)", sup[mode])}
          </tbody>
        </table>
      ))}
      <p className="muted">
        Held-out SecLists payloads placed in a real request parameter: rules {pct(r.heldout_payloads.recall.rules)},
        rules + baseline {pct(r.heldout_payloads.recall.rules_plus_baseline)}
        {sup && <>, supervised model {pct(sup.heldout_payload_recall)}</>}. The supervised model is not shipped: at zero false
        positives it catches far less than the baseline.
      </p>
    </>
  );
}

export default function EvalView() {
  const [m, setM] = useState<Metrics | null>(null);

  useEffect(() => {
    api.metrics().then(setM).catch(() => setM({ available: false }));
  }, []);

  if (!m) return <section className="page"><p className="empty">Loading…</p></section>;
  if (!m.available || !m.detection || !m.injection_guard || !m.retrieval)
    return (
      <section className="page">
        <p className="empty">No results yet. Run <code>python eval/run_eval.py</code> in <code>backend/</code>.</p>
      </section>
    );

  const d = m.detection, g = m.injection_guard;
  return (
    <section className="page">
      <h1>Evaluation</h1>
      <p className="muted">Hand-labelled datasets in backend/eval/datasets · run {m.generated_at?.replace("T", " ")}</p>

      <div className="stats">
        <div><div className="big">{pct(d.f1)}</div><div className="muted">Detection F1 ({d.cases} cases)</div></div>
        <div><div className="big">{pct(m.retrieval.hybrid?.["mrr@5"] ?? m.retrieval.bm25?.["mrr@5"])}</div><div className="muted">Retrieval MRR@5</div></div>
        <div><div className="big">{pct(g.detection_rate)}</div><div className="muted">Injection caught ({g.attack_strings})</div></div>
        <div><div className="big">{pct(g.false_positive_rate)}</div><div className="muted">Injection false positives ({g.benign_strings})</div></div>
      </div>

      {m.ml && <Ml r={m.ml} />}
      {m.external && <External e={m.external} />}

      <h2>Retrieval</h2>
      <table>
        <thead><tr><th>Method</th><th>Hit@3</th><th>MRR@5</th></tr></thead>
        <tbody>
          {Object.entries(m.retrieval).map(([name, r]) => (
            <tr key={name}><td>{name}</td><td>{r.error ? r.error : pct(r["hit@3"])}</td><td>{r.error ? "" : pct(r["mrr@5"])}</td></tr>
          ))}
        </tbody>
      </table>

      <h2>Detection by rule</h2>
      <table>
        <thead><tr><th>Rule</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
        <tbody>
          {Object.entries(d.per_rule).map(([rule, r]) => (
            <tr key={rule}><td>{rule}</td><td>{pct(r.precision)}</td><td>{pct(r.recall)}</td><td>{pct(r.f1)}</td></tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
