import { useCallback, useEffect, useRef, useState } from "react";
import { api, AuthError, type Alert, type BaselineInfo, type Health, type Me, type Site } from "./api";
import AlertDetail from "./AlertDetail";
import EvalView from "./EvalView";
import Login from "./Login";
import SitesView from "./SitesView";
import UsersView from "./UsersView";

type View = "alerts" | "sites" | "users" | "eval";

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined); // undefined: still checking the session

  useEffect(() => {
    api.me().then(setMe).catch(() => setMe(null));
  }, []);

  if (me === undefined) return null;
  if (me === null) return <Login onLogin={setMe} />;
  return <Dashboard me={me} onSignedOut={() => setMe(null)} />;
}

function Dashboard({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const [view, setView] = useState<View>("alerts");
  const [health, setHealth] = useState<Health | null>(null);
  const [sites, setSites] = useState<Site[]>([]);
  const [siteId, setSiteId] = useState<string>(""); // "" = all visible sites
  const [baseline, setBaseline] = useState<BaselineInfo | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const baselineInput = useRef<HTMLInputElement>(null);
  const canWrite = me.role !== "demo";
  const target = siteId || null; // actions on "All sites" go to the user's manual-upload site

  const fail = useCallback((e: unknown) => {
    if (e instanceof AuthError) onSignedOut();
    else setError(String((e as Error).message));
  }, [onSignedOut]);

  const refresh = useCallback(async () => {
    api.health().then(setHealth).catch(() => undefined);
    try {
      const [list, siteList] = await Promise.all([api.alerts(target), api.sites()]);
      setAlerts(list);
      setSites(siteList);
      setSelectedId((id) => (id && list.some((a) => a.id === id) ? id : list[0]?.id ?? null));
      api.baseline(target).then(setBaseline).catch(() => setBaseline(null));
    } catch (e) {
      fail(e);
    }
  }, [target, fail]);

  useEffect(() => { refresh(); }, [refresh]);

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await refresh();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const signOut = () => api.logout().finally(onSignedOut);
  const replace = (updated: Alert) => setAlerts((xs) => xs.map((a) => (a.id === updated.id ? updated : a)));
  const selected = alerts.find((a) => a.id === selectedId) ?? null;
  const siteName = new Map(sites.map((s) => [s.id, s.name]));
  const tabs: [View, string][] = [
    ["alerts", "Alerts"],
    ["sites", "Sites"],
    ...(me.role === "admin" ? [["users", "Users"] as [View, string]] : []),
    ["eval", "Evaluation"],
  ];

  return (
    <div className="app">
      <header>
        <div className="brand">ThreatLens</div>
        <nav>
          {tabs.map(([v, label]) => (
            <button key={v} className={view === v ? "tab on" : "tab"} onClick={() => setView(v)}>{label}</button>
          ))}
        </nav>
        <select className="site-select" value={siteId} onChange={(e) => setSiteId(e.target.value)} aria-label="Site">
          <option value="">All sites</option>
          {sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select>
        <div className="status">
          {health && (
            <>
              <span className={health.provider.available === false || health.database?.ok === false ? "dot off" : "dot on"} />
              {health.provider.name}
              {health.provider.available === false && " (model not loaded, using rules)"} · {health.knowledge_base.documents} docs
              {" · "}
              {baseline?.learned
                ? <span title={`Learned ${baseline.learned_at ?? ""}`}>baseline: {baseline.requests?.toLocaleString()} requests</span>
                : "no baseline"}
            </>
          )}
          <span className="who">{me.username} ({me.role})</span>
          <button className="link" onClick={signOut}>Sign out</button>
        </div>
      </header>

      {error && <div className="error" onClick={() => setError(null)}>{error}</div>}

      {view === "eval" && <EvalView />}
      {view === "sites" && <SitesView me={me} sites={sites} onChange={refresh} />}
      {view === "users" && me.role === "admin" && <UsersView me={me} />}
      {view === "alerts" && (
        <main>
          <aside>
            {canWrite && (
              <div className="toolbar">
                <button disabled={busy} onClick={() => run(() => api.loadSample(target))}>Load sample</button>
                <button disabled={busy} onClick={() => fileInput.current?.click()}>Upload log</button>
                <button className="quiet" disabled={busy} title="Learn what normal traffic looks like from a log of ordinary browsing"
                  onClick={() => baselineInput.current?.click()}>Learn baseline</button>
                <button className="quiet" disabled={busy || !alerts.length || !siteId}
                  title={siteId ? "Delete this site's alerts" : "Pick a site first"}
                  onClick={() => run(async () => { await api.clear(siteId); setSelectedId(null); })}>
                  Clear
                </button>
                <input ref={fileInput} type="file" accept=".log,.txt" hidden
                  onChange={(e) => { const f = e.target.files?.[0]; if (f) run(() => api.upload(target, f)); e.target.value = ""; }} />
                <input ref={baselineInput} type="file" accept=".log,.txt" hidden
                  onChange={(e) => { const f = e.target.files?.[0]; if (f) run(() => api.learnBaseline(target, f)); e.target.value = ""; }} />
              </div>
            )}
            {alerts.length === 0 ? (
              <p className="empty">
                {canWrite ? "No alerts yet. Load the sample log or upload an Nginx/Apache access log." : "No alerts on this site."}
              </p>
            ) : (
              <ul className="list">
                {alerts.map((a) => (
                  <li key={a.id} className={a.id === selectedId ? "row on" : "row"} onClick={() => setSelectedId(a.id)}>
                    <span className={`sev ${a.severity}`} title={a.severity} />
                    <div className="row-main">
                      <div className="row-title">{a.title}</div>
                      <div className="row-meta">
                        {!siteId && sites.length > 1 && <>{siteName.get(a.site_id ?? "") ?? "?"} · </>}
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
