import { useEffect, useState } from "react";
import { api, type Metrics } from "./api";

const pct = (x?: number) => (x === undefined ? "–" : `${Math.round(x * 1000) / 10}%`);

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
