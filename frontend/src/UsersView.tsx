import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type Me, type UserRow } from "./api";

export default function UsersView({ me }: { me: Me }) {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [form, setForm] = useState({ username: "", password: "", role: "owner" as "owner" | "admin" });
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => api.users().then(setUsers).catch((e) => setError((e as Error).message)), []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const create = (e: FormEvent) => {
    e.preventDefault();
    act(async () => {
      await api.createUser(form.username, form.password, form.role);
      setForm({ username: "", password: "", role: "owner" });
    });
  };

  return (
    <div className="page">
      <h1>Users</h1>
      <p className="muted">Owners are customers: each sees only their own sites and alerts. Passwords need 12+ characters.</p>
      {error && <p className="error-inline">{error}</p>}
      <form className="inline-form" onSubmit={create}>
        <input placeholder="username" autoComplete="off" value={form.username}
          onChange={(e) => setForm({ ...form, username: e.target.value })} />
        <input placeholder="password" type="password" autoComplete="new-password" value={form.password}
          onChange={(e) => setForm({ ...form, password: e.target.value })} />
        <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as "owner" | "admin" })}>
          <option value="owner">owner</option>
          <option value="admin">admin</option>
        </select>
        <button className="primary" disabled={!form.username || form.password.length < 12}>Add user</button>
      </form>
      <table>
        <thead>
          <tr><th>User</th><th>Role</th><th>Status</th><th /></tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id}>
              <td>{u.username}</td>
              <td>{u.role}</td>
              <td>{u.disabled ? "disabled" : "active"}</td>
              <td className="actions">
                {u.username !== me.username && (
                  <button className="quiet" onClick={() => act(() => api.setDisabled(u.id, !u.disabled))}>
                    {u.disabled ? "Enable" : "Disable"}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
