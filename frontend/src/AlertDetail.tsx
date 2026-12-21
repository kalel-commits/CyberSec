import { useEffect, useState } from "react";
import { api, type Alert, type GuardFinding, type KbDoc } from "./api";
const SEV_RANK: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3 };

function Findings({ items }: { items: GuardFinding[] }) {
  if (!items.length) return null;
  return (
    <ul className="findings">
      {items.map((f, i) => (
        <li key={i} className={f.blocked ? "blocked" : ""}>
          {f.owasp_llm !== "n/a" && <span className="tag">{f.owasp_llm.split(" ")[0]}</span>}
          {f.detail}
        </li>
      ))}
    </ul>
  );
}

export default function AlertDetail({ alert, onChange }: { alert: Alert; onChange: (a: Alert) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openDoc, setOpenDoc] = useState<KbDoc | null>(null);
  const t = alert.triage;
  const [notify, setNotify] = useState<string | null>(null);
  useEffect(() => {
    // Forget the previous alert's status, and ignore an answer that arrives after another alert was opened.
    let current = true;
    setNotify(null);
    api.alert(alert.id).then((a) => { if (current) setNotify(a.notify); }).catch(() => {});
    return () => { current = false; };
  }, [alert.id, alert.severity, alert.count]);

  const act = async (fn: () => Promise<Alert>) => {
    setBusy(true);
    setError(null);
    try {
      onChange(await fn());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const toggleDoc = async (id: string) => {
    if (openDoc?.id === id) return setOpenDoc(null);
    try {
      setOpenDoc(await api.doc(id));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <article>
      <h1>{alert.title}</h1>
      <dl className="meta">
        <div><dt>Severity</dt><dd><span className={`sev ${alert.severity}`} /> {alert.severity}</dd></div>
        <div><dt>OWASP</dt><dd>{alert.owasp}</dd></div>
        <div><dt>ATT&CK</dt><dd>{alert.attack.join(", ")}</dd></div>
        <div><dt>Source</dt><dd>{alert.src_ip}</dd></div>
        <div><dt>Requests</dt><dd>{alert.count} · HTTP {alert.statuses.join(", ")}</dd></div>
        {alert.first_seen && <div><dt>Seen</dt><dd>{alert.first_seen.replace("T", " ").slice(0, 19)}</dd></div>}
      </dl>

      {alert.details && alert.details.length > 0 && (
        <>
          <h2>Why it was flagged</h2>
          <ul className="findings">
            {alert.details.map((d) => <li key={d}>{d}</li>)}
          </ul>
        </>
      )}

      <h2>Evidence</h2>
      <pre className="evidence">{alert.evidence.join("\n")}</pre>
      <Findings items={alert.guard_findings} />

      <h2>
        AI triage
        {t && <span className="sub">{t.provider} · {t.model} · {(t.latency_ms / 1000).toFixed(1)}s</span>}
      </h2>
      {!t ? (
        <button className="primary" disabled={busy} onClick={() => act(() => api.triage(alert.id))}>
          {busy ? "Analysing…" : "Run triage"}
        </button>
      ) : (
        <div className="triage">
          <p>{t.summary}</p>
          {(!t.likely_true_positive || SEV_RANK[t.severity] < SEV_RANK[alert.severity]) && (
            <p className="review-note">
              The AI rates this lower than the detection rule ({alert.severity}). That is its opinion only: the
              evidence above can contain text written to mislead it, so the alert's severity, status and
              notifications stay as the rule decided. Check the evidence before dismissing.
            </p>
          )}
          <dl className="meta">
            <div><dt>AI verdict</dt><dd>{t.likely_true_positive ? "Likely malicious" : "Likely benign"}</dd></div>
            <div><dt>AI severity</dt><dd><span className={`sev ${t.severity}`} /> {t.severity}</dd></div>
            <div><dt>Confidence</dt><dd>{t.confidence}</dd></div>
            <div><dt>Category</dt><dd>{t.owasp_category} · {t.attack_techniques.join(", ")}</dd></div>
          </dl>
          <h3>Recommended actions</h3>
          <ol>{t.recommended_actions.map((a, i) => <li key={i}>{a}</li>)}</ol>
          <h3>Sources</h3>
          <ul className="sources">
            {t.citations.map((c) => (
              <li key={c.id}>
                <button className="link" onClick={() => toggleDoc(c.id)}>{c.title}</button>
                <span className="muted"> — {c.source}</span>
                {openDoc?.id === c.id && <p className="doc">{openDoc.text}</p>}
              </li>
            ))}
          </ul>
          <Findings items={t.guard_findings} />
          <button className="quiet" disabled={busy} onClick={() => act(() => api.triage(alert.id))}>Re-run</button>
        </div>
      )}

      {notify && (
        <p className={notify === "failed" ? "error-inline" : "muted"}>
          Notification: {notify === "failed" ? "failed (check the channel on the Sites page)"
            : notify === "suppressed" ? "held back by the rate limit (included in a summary)"
            : notify === "dropped" ? "not sent (the queue was full)" : "sent"}
        </p>
      )}
      <div className="decide">
        <span className="muted">Analyst decision</span>
        <button disabled={busy || alert.status === "confirmed"} onClick={() => act(() => api.decide(alert.id, "confirmed"))}>
          Confirm incident
        </button>
        <button className="quiet" disabled={busy || alert.status === "false_positive"}
          onClick={() => act(() => api.decide(alert.id, "false_positive"))}>
          False positive
        </button>
      </div>
      {error && <p className="error-inline">{error}</p>}
    </article>
  );
}
