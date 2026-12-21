import { useEffect, useState } from "react";
import { api, type NotifyKind, type NotifySettings } from "./api";

const KINDS: { kind: NotifyKind; label: string; placeholder: string }[] = [
  { kind: "discord", label: "Discord", placeholder: "https://discord.com/api/webhooks/…" },
  { kind: "slack", label: "Slack", placeholder: "https://hooks.slack.com/services/…" },
  { kind: "email", label: "Email", placeholder: "secops@example.com" },
];

/** Where this account's alerts are sent. Targets are secrets: the server only ever returns them masked. */
export default function NotifyPanel() {
  const [data, setData] = useState<NotifySettings | null>(null);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [note, setNote] = useState<string | null>(null);

  useEffect(() => { api.notify().then(setData).catch((e) => setNote((e as Error).message)); }, []);

  const act = async (fn: () => Promise<NotifySettings | void>, done?: string) => {
    setNote(null);
    try {
      const r = await fn();
      if (r) setData(r);
      if (done) setNote(done);
    } catch (e) {
      setNote((e as Error).message);
    }
  };

  if (!data) return note ? <p className="error-inline">{note}</p> : null;
  return (
    <section className="notify">
      <h2>Notifications</h2>
      <p className="muted">
        Signature-rule alerts of high severity or above, from the agent, go here within seconds: on creation and when
        they get worse, at most 10 per site every 10 minutes. Baseline and error-burst alerts never notify; they wait
        under Needs review.
      </p>
      {!data.secret_key_set && <p className="error-inline">Set SECRET_KEY on the server to store channels (they are kept encrypted).</p>}
      <table>
        <tbody>
          {KINDS.map(({ kind, label, placeholder }) => {
            const current = data.channels.find((c) => c.kind === kind);
            const fromEnv = !current && data.env_defaults?.includes(kind);
            const disabled = kind === "email" && !data.email_available;
            return (
              <tr key={kind}>
                <td>{label}</td>
                <td>
                  {current ? <code>{current.masked}</code>
                    : fromEnv ? <span className="muted">set in the server environment</span>
                    : disabled ? <span className="muted">not configured on this server (SMTP)</span>
                    : <input placeholder={placeholder} value={drafts[kind] ?? ""} maxLength={500}
                        onChange={(e) => setDrafts({ ...drafts, [kind]: e.target.value })} />}
                </td>
                <td className="actions">
                  {!current && !fromEnv && !disabled && (
                    <button className="quiet" disabled={!drafts[kind]?.trim()}
                      onClick={() => act(async () => { const r = await api.setChannel(kind, drafts[kind]); setDrafts({ ...drafts, [kind]: "" }); return r; })}>
                      Save
                    </button>
                  )}
                  {current && (
                    <>
                      <button className="quiet" onClick={() => act(async () => {
                        const r = await api.testChannel(kind);
                        if (!r.ok) throw new Error(`Test failed: ${r.error}`);
                      }, `Test message sent to ${label}.`)}>Send test</button>
                      <button className="quiet" onClick={() => act(() => api.deleteChannel(kind))}>Remove</button>
                    </>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {note && <p className="muted">{note}</p>}
    </section>
  );
}
