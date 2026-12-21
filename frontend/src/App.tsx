import { useCallback, useEffect, useRef, useState } from "react";
import { api, AuthError, streamUrl, type Alert, type BaselineInfo, type Health, type Me, type Site, type SiteSeen } from "./api";
import AlertDetail from "./AlertDetail";
import EvalView from "./EvalView";
import Login from "./Login";
import SitesView from "./SitesView";
import UsersView from "./UsersView";
import StatusView from "./StatusView";

type View = "alerts" | "review" | "sites" | "users" | "status" | "eval";

const RANK: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3 };
const bySeverity = (a: Alert, b: Alert) =>
  RANK[b.severity] - RANK[a.severity] || (a.first_seen ?? "").localeCompare(b.first_seen ?? "");
const POLL_MS = 15000; // while the live stream is down (the free instance sleeps)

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
  // A notification links to /?alert=<id>: open that alert.
  const [selectedId, setSelectedId] = useState<string | null>(() => new URLSearchParams(window.location.search).get("alert"));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState(false);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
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
      setSelectedId((id) => (id && list.some((a) => a.id === id) ? id : (list.find((a) => !a.needs_review) ?? list[0])?.id ?? null));
      api.baseline(target).then(setBaseline).catch(() => setBaseline(null));
    } catch (e) {
      fail(e);
    }
  }, [target, fail]);

  useEffect(() => { refresh(); }, [refresh]);

  // While the stream is down: only alerts and sites, so a few open tabs stay well under the per-IP rate limit.
  const pollAlerts = useCallback(async () => {
    try {
      const [list, siteList] = await Promise.all([api.alerts(target), api.sites()]);
      setAlerts(list);
      setSites(siteList);
    } catch (e) {
      if (e instanceof AuthError) onSignedOut();
    }
  }, [target, onSignedOut]);

  // Live updates: one stream per site filter and site list; poll every 15 s whenever it is down.
  const siteKey = sites.map((s) => s.id).sort().join(",");
  useEffect(() => {
    let es: EventSource | null = null;
    let poll: number | undefined;
    const startPolling = () => {
      if (poll === undefined) poll = window.setInterval(() => {
        pollAlerts();
        if (es?.readyState === EventSource.CLOSED) connect(); // e.g. after the server woke up again
      }, POLL_MS);
    };
    const onAlert = (e: MessageEvent) => {
      const a: Alert = JSON.parse(e.data);
      if (siteId && a.site_id !== siteId) return;
      setAlerts((xs) => [...xs.filter((x) => x.id !== a.id), a].sort(bySeverity));
      if (e.type === "alert.created") {
        setFresh((f) => new Set(f).add(a.id));
        window.setTimeout(() => setFresh((f) => { const n = new Set(f); n.delete(a.id); return n; }), 4000);
      }
    };
    const onSeen = (e: MessageEvent) => {
      const { site_id, ...seen }: SiteSeen = JSON.parse(e.data);
      setSites((xs) => xs.map((s) => (s.id === site_id ? { ...s, ...seen } : s)));
    };
    function connect() {
      es?.close();
      es = new EventSource(streamUrl(siteId || null));
      es.addEventListener("alert.created", onAlert as EventListener);
      es.addEventListener("alert.updated", onAlert as EventListener);
      es.addEventListener("site.seen", onSeen as EventListener);
      es.onopen = () => {
        setLive(true);
        if (poll !== undefined) { window.clearInterval(poll); poll = undefined; pollAlerts(); } // catch up on what was missed
      };
      es.onerror = () => { setLive(false); startPolling(); };
    }
    connect();
    return () => { es?.close(); if (poll !== undefined) window.clearInterval(poll); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [siteId, siteKey]);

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
  const review = alerts.filter((a) => a.needs_review);
  const shown = view === "review" ? review : alerts.filter((a) => !a.needs_review);
  // The selected alert stays open even when a decision moves it to the other tab.
  const selected = alerts.find((a) => a.id === selectedId) ?? null;
  const siteName = new Map(sites.map((s) => [s.id, s.name]));
  const tabs: [View, string][] = [
    ["alerts", "Alerts"],
    ["review", "Needs review"],
    ["sites", "Sites"],
    ...(me.role === "admin" ? [["users", "Users"] as [View, string], ["status", "Status"] as [View, string]] : []),
    ["eval", "Evaluation"],
  ];

  return (
    <div className="app">
      <header>
        <div className="brand">ThreatLens</div>
        <nav>
          {tabs.map(([v, label]) => (
            <button key={v} className={view === v ? "tab on" : "tab"} onClick={() => setView(v)}
              title={v === "review" ? "Alerts from the learned baseline and error bursts: right about half the time, so they wait for you and never notify" : undefined}>
              {label}{v === "review" && review.length > 0 && <span className="badge">{review.length}</span>}
            </button>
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
          <span className="live" title={live ? "New alerts appear as they are detected" : "Live updates paused; refreshing every 15 s"}>
            {live ? "live" : "reconnecting…"}
          </span>
          <span className="who">{me.username} ({me.role})</span>
          <button className="link" onClick={signOut}>Sign out</button>
        </div>
      </header>

      {error && <div className="error" onClick={() => setError(null)}>{error}</div>}

      {view === "eval" && <EvalView />}
      {view === "sites" && <SitesView me={me} sites={sites} onChange={refresh} />}
      {view === "users" && me.role === "admin" && <UsersView me={me} />}
      {view === "status" && me.role === "admin" && <StatusView />}
      {(view === "alerts" || view === "review") && (
        <main>
          <aside>
            {view === "review" && (
              <p className="muted review-note">
                The learned baseline and error-burst rules are right about half the time on real traffic, so their
                alerts wait here instead of notifying anyone. Confirm the real ones; dismiss the rest.
              </p>
            )}
            {view === "alerts" && canWrite && (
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
            {shown.length === 0 ? (
              <p className="empty">
                {view === "review" ? "Nothing waiting for review."
                  : canWrite ? "No alerts yet. Load the sample log, upload an Nginx/Apache access log, or install the agent (Sites)." : "No alerts on this site."}
              </p>
            ) : (
              <ul className="list">
                {shown.map((a) => (
                  <li key={a.id} className={`row${a.id === selectedId ? " on" : ""}${fresh.has(a.id) ? " fresh" : ""}`}
                    onClick={() => setSelectedId(a.id)}>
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
