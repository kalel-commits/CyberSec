# Deploying ThreatLens for free: Render + Neon

This is the production set-up the project is built for: the app on Render's free web service (one Docker
container) and its data in a free Neon Postgres database. It costs nothing, with two limits to know before you
rely on it:
- It isn't highly available, and the free instance sleeps when idle. The first request after that takes up to
  a minute.
- Neon's free compute hours don't cover round-the-clock monitoring. See "Neon's compute hours" below.

## 1. The database (Neon)

1. Create a project at https://neon.tech (free plan: 1 GB storage per project, as of December 2026). Pick the region closest to your Render
   region (Frankfurt ↔ `eu-central-1`, Oregon ↔ `us-west-2`).
2. Copy the **direct** connection string, not the pooled one. It has no `-pooler` in its host name.
   ThreatLens keeps its own small pool (`DB_POOL_MAX`, default 4), and the pooled endpoint's transaction mode
   doesn't suit it.

   It looks like `postgresql://user:password@ep-xxx.eu-central-1.aws.neon.tech/neondb?sslmode=require`.
   `sslmode=require` is added for you if it's missing.

Neon's free compute sleeps after a few minutes idle; the first query after that takes about a second. Nothing
to do about it.

## 2. The app (Render)

1. On https://render.com: **New → Blueprint**, pick this repository. `render.yaml` describes the service.
2. Render asks for the values marked `sync: false`:

   | Variable | Value |
   |---|---|
   | `DATABASE_URL` | the Neon connection string from step 1 |
   | `ADMIN_USERNAME` / `ADMIN_PASSWORD` | your admin login (12+ characters); created on the first start only |
   | `GROQ_API_KEY` | from https://console.groq.com, for AI triage (free tier) |
   | `PUBLIC_URL` | the service's address, e.g. `https://threatlens-xxxx.onrender.com` (links in alert messages) |
   | `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | optional, for email alerts; leave empty otherwise |

   `render.yaml` sets the rest:
   - `SECRET_KEY`, generated once. Don't change it later: it encrypts stored webhook URLs.
   - `TRUST_PROXY=1`.
   - `LOG_JSON=1`.
   - `DB_QUOTA_MB=512`.
   - The public demo login.
3. Deploy. The schema is created on the first start; later deploys upgrade it automatically.

## 3. Check it

Do these once after the first deploy. Replace `$TL` with your address.

```bash
curl -s $TL/api/health          # "status": "ok", "database": {"backend": "postgres", "ok": true}
```

**Sign-in and the session cookie.** Log in with your admin account. In the browser's dev tools, the `tl_session`
cookie should be `HttpOnly`, `Secure` and `SameSite=Strict`. If `Secure` is missing, ThreatLens doesn't know
it's behind HTTPS: check that `TRUST_PROXY=1`.

**Client addresses.** Rate limits and login lockout must count each visitor's real address. They must not count:
- an `X-Forwarded-For` value that a client wrote itself;
- one address shared by everyone, such as the proxy's own address.

Render's proxy appends the real address as the last hop, and ThreatLens reads only that one. The check has two
steps. First, from your computer, send 10 failed logins, each claiming a different address:

```bash
for i in $(seq 1 11); do
  curl -s -o /dev/null -w "%{http_code} " -X POST $TL/api/auth/login \
    -H "Content-Type: application/json" -H "X-Forwarded-For: 10.9.8.$i" \
    -d "{\"username\": \"nobody$i\", \"password\": \"wrong\"}"
done; echo
```

- **Expected:** `401` ten times, then `429` on the eleventh. ThreatLens saw through the forged addresses.
- **If you get `401` eleven times,** client addresses are being taken from the forged header: check
  `TRUST_PROXY`, and that nothing else sits in front of Render.

Second, within 15 minutes, try one wrong login from a different network, such as a phone on mobile data. It
must get `401`, not `429`.
- **If it gets `429`,** everyone is being counted as one address, so one attacker would lock out every user.
  Either `TRUST_PROXY` is off, or another proxy adds its own hop after the client.

This locks your computer's address out of logging in for 15 minutes, so run it last. The lockout is kept in
memory, so a restart or deploy clears it too.

## 4. Connect a server

1. Sign in, open **Sites → Add site**, and copy the key. It's shown once.
2. On the web server, install the agent as described in [`agent/README.md`](../agent/README.md):
   ```bash
   THREATLENS_KEY=tl_... python3 threatlens_agent.py --url $TL --file /var/log/nginx/access.log
   ```
3. Within a few seconds the Sites page shows the agent's last contact. For the first 7 days the site's
   baseline is learning, and signature rules alert from the first line.
4. Add a Discord or Slack webhook under **Sites → Notifications** and press **Send test**.

## 5. Keeping it running

- **Free hours.** Render's free plan gives 750 instance hours a month, enough for one service running all
  month (about 744 hours). An agent sends at least a heartbeat a minute, which keeps the instance awake.
  That's what you want for monitoring, but don't run a second free service on the same account.
- **Sleeping.** With no agent connected, the instance sleeps after 15 minutes. Agents buffer in the log file
  while it wakes, so nothing is lost. Silent-agent checks don't run while it sleeps; they catch up on waking.
- **Neon's compute hours.** As of December 2026, Neon's free plan gives each project 100 CU-hours a month
  (400 hours at the smallest size, 0.25 CU). The compute sleeps after 5 idle minutes.
  - A connected agent writes at least once a minute, so the database never sleeps. Running all month needs
    about 186 CU-hours, so the free allowance runs out around day 16.
  - Neon then suspends the compute until the next month. ThreatLens answers 503 and stores nothing; agents
    keep their place in the log, but anything older than the log's rotation is lost.
  - Uptime pingers and Render's health check also wake the database.
  - For real round-the-clock monitoring, use Neon's paid plan or any other Postgres. The free plan suits demos
    and part-time monitoring.
  - Check the current numbers on https://neon.com/docs/introduction/free-plan before relying on them.
- **Is ThreatLens itself up?** Point a free uptime monitor (e.g. UptimeRobot, 5-minute checks) at
  `$TL/api/health`. It answers 503 when the database is unreachable.
- **Storage.** The **Status** page shows the database size against `DB_QUOTA_MB`. Retention keeps it bounded:
  alerts are deleted 90 days after their last change, dismissed ones after 30. Above 80%, dismissed alerts are
  kept only 7 days.
- **Logs.** Render keeps recent logs, one JSON object per line. Search them for `"level": "WARNING"`.
- **Rolling back.** Render keeps earlier deploys ("Rollback" on a deploy). Migrations only add tables and
  columns, so an earlier version still runs on a newer database. Restore a Neon branch if data must go back too.

## Moving from the old single-file version

The first public version kept its data in a SQLite file on the instance's disk. Render's free disk is wiped on
every deploy, so there is nothing to move: set `DATABASE_URL` as above and deploy. The admin account is created
from `ADMIN_USERNAME` / `ADMIN_PASSWORD`, and the public demo is seeded again.
