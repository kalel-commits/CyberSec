import NotifyPanel from "./NotifyPanel";
import { useState, type FormEvent } from "react";
import { api, type Me, type Site } from "./api";

function when(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "never";
}

export default function SitesView({ me, sites, onChange }: { me: Me; sites: Site[]; onChange: () => void }) {
  const [name, setName] = useState("");
  const [shownKey, setShownKey] = useState<{ site: string; key: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const create = (e: FormEvent) => {
    e.preventDefault();
    act(async () => {
      const r = await api.createSite(name);
      setShownKey({ site: r.site.name, key: r.key });
      setCopied(false);
      setName("");
    });
  };

  return (
    <div className="page">
      <h1>Sites</h1>
      <p className="muted">
        Each website you monitor has its own key. The agent on that web server sends its access log with the key;
        the key can't open this dashboard.
      </p>

      {shownKey && (
        <div className="keybox">
          <strong>Key for {shownKey.site}</strong>
          <code>{shownKey.key}</code>
          <div>
            <button onClick={() => navigator.clipboard.writeText(shownKey.key).then(() => setCopied(true))}>
              {copied ? "Copied" : "Copy"}
            </button>{" "}
            <button className="quiet" onClick={() => setShownKey(null)}>Done</button>
          </div>
          <p className="muted">This key is shown once. Store it now; you can rotate it later if it's lost.</p>
        </div>
      )}
      {error && <p className="error-inline">{error}</p>}

      {me.role !== "demo" && (
        <form className="inline-form" onSubmit={create}>
          <input placeholder="New site name, e.g. shop.example.com" value={name} maxLength={60}
            onChange={(e) => setName(e.target.value)} />
          <button className="primary" disabled={!name.trim()}>Add site</button>
        </form>
      )}

      <table>
        <thead>
          <tr><th>Site</th><th>Key</th><th>Last contact</th><th>Lines</th><th>Baseline</th><th /></tr>
        </thead>
        <tbody>
          {sites.map((s) => (
            <tr key={s.id}>
              <td>{s.name} {s.is_demo && <span className="tag">demo</span>}</td>
              <td>{s.key_prefix ? <code>{s.key_prefix}…</code> : <span className="muted">none</span>}</td>
              <td>{when(s.last_seen_at)}</td>
              <td title={s.dropped_lines ? `${s.dropped_lines.toLocaleString()} lines dropped by the agent` : undefined}>
                {s.lines_received.toLocaleString()}
                {s.dropped_lines > 0 && <span className="muted"> ({s.dropped_lines.toLocaleString()} dropped)</span>}
              </td>
              <td>
                {s.baseline_state === "active"
                  ? (s.learned_requests ? "active" : <span className="muted">none</span>)
                  : <span className="muted">learning · {s.learned_requests.toLocaleString()} requests</span>}
              </td>
              <td className="actions">
                {s.writable && (
                  <>
                    <button className="quiet" onClick={() => act(async () => {
                      const r = await api.rotateKey(s.id);
                      setShownKey({ site: s.name, key: r.key });
                      setCopied(false);
                    })}>{s.key_prefix ? "Rotate key" : "New key"}</button>
                    {s.learned_requests > 0 && (
                      <button className="quiet" title="Forget what this site's traffic looks like and learn it again"
                        onClick={() => {
                          if (confirm(`Relearn normal traffic for ${s.name}? Its baseline stops scoring until the learning period ends.`)) act(() => api.relearn(s.id));
                        }}>Relearn</button>
                    )}
                    {s.key_prefix && (
                      <button className="quiet" onClick={() => {
                        if (confirm(`Revoke the key for ${s.name}? Its agent stops being able to send logs.`)) act(() => api.revokeKey(s.id));
                      }}>Revoke</button>
                    )}
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {sites.length === 0 && <p className="empty">No sites yet.</p>}
      {me.role !== "demo" && <NotifyPanel />}
    </div>
  );
}
