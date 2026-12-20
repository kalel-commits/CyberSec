import { useEffect, useState, type FormEvent } from "react";
import { api, type Me } from "./api";

export default function Login({ onLogin }: { onLogin: (me: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [demo, setDemo] = useState<{ username: string; password: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.authConfig().then((c) => setDemo(c.demo)).catch(() => undefined);
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onLogin(await api.login(username, password));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form onSubmit={submit}>
        <div className="brand">ThreatLens</div>
        <label>
          Username
          <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          Password
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {error && <p className="error-inline">{error}</p>}
        <button className="primary" disabled={busy || !username || !password}>Sign in</button>
        {demo && (
          <p className="muted hint">
            Public demo: <code>{demo.username}</code> / <code>{demo.password}</code>{" "}
            <button type="button" className="link" onClick={() => { setUsername(demo.username); setPassword(demo.password); }}>
              fill in
            </button>
          </p>
        )}
      </form>
    </div>
  );
}
