import { useCallback, useEffect, useState } from "react";
import { api, type SystemStatus } from "./api";

const mb = (bytes: number | null) => (bytes == null ? "unknown" : `${(bytes / 1024 / 1024).toFixed(1)} MB`);

function ago(iso: string | null): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 90) return `${s} s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

/** Admin only: is every agent sending, are notifications going out, is the database filling up. */
export default function StatusView() {
  const [data, setData] = useState<SystemStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => api.status().then((d) => { setData(d); setError(null); })
    .catch((e) => setError((e as Error).message)), []);
  useEffect(() => {
    load();
    const timer = window.setInterval(load, 30_000);
    return () => window.clearInterval(timer);
  }, [load]);

  if (!data) return <div className="page">{error ? <p className="error-inline">{error}</p> : <p className="muted">Loading…</p>}</div>;
  const db = data.database;
  const used = db.bytes != null && db.quota_bytes > 0 ? Math.round((100 * db.bytes) / db.quota_bytes) : null;
  const agents = data.sites.filter((s) => s.has_key && !s.is_demo);
  return (
    <div className="page">
      <h1>Status</h1>
      {error && <p className="error-inline">{error}</p>}
      {db.warning && (
        <p className="error-inline">
          The database is above 80% of its quota: dismissed alerts are now kept 7 days instead of 30. Lower
          RETAIN_ALERTS_DAYS or move to a larger plan.
        </p>
      )}
      <dl className="meta">
        <div><dt>Database</dt><dd>{db.backend} · {mb(db.bytes)} of {mb(db.quota_bytes)}{used != null && ` (${used}%)`}</dd></div>
        <div><dt>Last cleanup</dt><dd>{data.cleanup ? `${ago(data.cleanup.ran_at)} · deleted ${
          Object.entries(data.cleanup.deleted).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(", ") || "nothing"}` : "not yet"}</dd></div>
        <div><dt>Notifications (24 h)</dt><dd>{data.notifications.sent_24h} sent · {data.notifications.failed_24h} failed · {data.notifications.queue} waiting</dd></div>
        <div><dt>Live viewers</dt><dd>{data.streams}</dd></div>
      </dl>
      <h2>Agents</h2>
      <table>
        <thead>
          <tr><th>Site</th><th>Owner</th><th>Last contact</th><th>Lines/min</th><th>Dropped</th><th>Agent</th><th>Baseline</th></tr>
        </thead>
        <tbody>
          {agents.map((s) => (
            <tr key={s.id} className={s.silent ? "silent" : undefined}>
              <td>{s.name}</td>
              <td>{s.owner ?? "-"}</td>
              <td>{s.silent ? <span className="error-inline">silent · {ago(s.last_seen_at)}</span> : ago(s.last_seen_at)}</td>
              <td>{s.lines_per_min}</td>
              <td>{s.dropped_lines || "-"}</td>
              <td>{s.agent_version ?? "-"}</td>
              <td>{s.baseline_state}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {agents.length === 0 && <p className="empty">No site has an agent key yet.</p>}
    </div>
  );
}
