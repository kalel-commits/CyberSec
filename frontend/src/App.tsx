import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Alert, type Health } from "./api";
import AlertDetail from "./AlertDetail";
import EvalView from "./EvalView";

type View = "alerts" | "eval";

export default function App() {
  const [view, setView] = useState<View>("alerts");
  const [health, setHealth] = useState<Health | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const baselineInput = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    api.health().then(setHealth).catch(() => undefined);
    try {
      const list = await api.alerts();
      setAlerts(list);
      setSelectedId((id) => id ?? list[0]?.id ?? null);
    } catch (e) {
      setError(String((e as Error).message));
    }
  }, []);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setError("Backend not reachable on :8000"));
    refresh();
  }, [refresh]);

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await refresh();
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  };

  const replace = (updated: Alert) => setAlerts((xs) => xs.map((a) => (a.id === updated.id ? updated : a)));
  const selected = alerts.find((a) => a.id === selectedId) ?? null;

  return (
    <div className="app">
      <header>
        <div className="brand">ThreatLens</div>
        <nav>
          <button className={view === "alerts" ? "tab on" : "tab"} onClick={() => setView("alerts")}>Alerts</button>
          <button className={view === "eval" ? "tab on" : "tab"} onClick={() => setView("eval")}>Evaluation</button>
        </nav>
        <div className="status">
          {health && (
            <>
              <span className={health.provider.available === false ? "dot off" : "dot on"} />
              {health.provider.name}
              {health.provider.available === false && " (model not loaded, using rules)"} · {health.knowledge_base.documents} docs · {health.knowledge_base.retrieval}
              {" · "}
              {health.baseline?.learned
                ? <span title={`Learned ${health.baseline.learned_at ?? ""}`}>baseline: {health.baseline.requests?.toLocaleString()} requests</span>
                : "no baseline"}
            </>
          )}
        </div>
      </header>

      {error && <div className="error" onClick={() => setError(null)}>{error}</div>}

      {view === "eval" ? (
        <EvalView />
      ) : (
        <main>
          <aside>
            <div className="toolbar">
              <button disabled={busy} onClick={() => run(api.loadSample)}>Load sample</button>
              <button disabled={busy} onClick={() => fileInput.current?.click()}>Upload log</button>
              <button className="quiet" disabled={busy} title="Learn what normal traffic looks like from a log of ordinary browsing"
                onClick={() => baselineInput.current?.click()}>Learn baseline</button>
              <button className="quiet" disabled={busy || !alerts.length} onClick={() => run(async () => { await api.clear(); setSelectedId(null); })}>
                Clear
              </button>
              <input ref={fileInput} type="file" accept=".log,.txt" hidden
                onChange={(e) => { const f = e.target.files?.[0]; if (f) run(() => api.upload(f)); e.target.value = ""; }} />
              <input ref={baselineInput} type="file" accept=".log,.txt" hidden
                onChange={(e) => { const f = e.target.files?.[0]; if (f) run(() => api.learnBaseline(f)); e.target.value = ""; }} />
            </div>
            {alerts.length === 0 ? (
              <p className="empty">No alerts yet. Load the sample log or upload an Nginx/Apache access log.</p>
            ) : (
              <ul className="list">
                {alerts.map((a) => (
                  <li key={a.id} className={a.id === selectedId ? "row on" : "row"} onClick={() => setSelectedId(a.id)}>
                    <span className={`sev ${a.severity}`} title={a.severity} />
                    <div className="row-main">
                      <div className="row-title">{a.title}</div>
                      <div className="row-meta">
                        {a.owasp.split(" ")[0]} · {a.src_ip} · {a.count}×
                        {a.guard_findings.length > 0 && <span className="flag">LLM01</span>}
                      </div>
                    </div>
                    {a.status !== "new" && <span className={`chip ${a.status}`}>{a.status.replace("_", " ")}</span>}
                  </li>
                ))}
              </ul>
            )}
          </aside>
          <section className="detail">
            {selected ? <AlertDetail key={selected.id} alert={selected} onChange={replace} /> : <p className="empty">Select an alert.</p>}
          </section>
        </main>
      )}
    </div>
  );
}
