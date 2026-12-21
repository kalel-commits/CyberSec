# ThreatLens demo kit

A complete deployment on one laptop: a small shop behind Nginx, the ThreatLens agent following its access log,
and ThreatLens on Postgres. Then a script attacks the shop and the alerts appear on the dashboard as they happen.

```bash
cd demo
docker compose up --build        # first build takes a few minutes; later starts take seconds
python attack.py                 # in another terminal: about a minute of shoppers and attacks
```

Open http://127.0.0.1:7860 and log in as `admin` / `demo-admin-password`. The shop itself is at
http://127.0.0.1:8080. Attacks sent before the agent is up aren't lost: on its first start the agent sends
everything the shop has logged so far.

## What runs

| Service | What it is |
|---|---|
| `site` | Nginx serving the shop; writes the standard combined access log to a shared volume |
| `agent` | `agent/threatlens_agent.py`, unchanged, following that log and sending it to ThreatLens |
| `threatlens` | the app, built from the repo's `Dockerfile` |
| `postgres` | its database |
| `setup` | runs once: creates the "Live demo shop" site, learns its normal traffic from the sample week, and gives the agent its key |

## The attack script

`attack.py` (standard library only) sends shoppers, whose requests are shaped like the sample normal week, mixed
with attacks:

- SQL injection
- XSS
- path traversal
- command injection
- SSRF to the cloud metadata address
- a `.env` / `.git` probe
- a sqlmap scan
- a brute force that ends in a successful login
- one request that no signature matches but the learned baseline flags

Expected result: about a dozen alerts, the brute force marked critical, the baseline's finds under Needs review,
and no shopper blamed.

```bash
python attack.py --rounds 5 --rate 5     # longer and faster
python attack.py --normal-only           # only shoppers: should raise nothing
python attack.py --seed 42               # repeat a run exactly
```

`backend/tests/test_demo.py` checks those promises without Docker. Every attack is detected, normal browsing
raises nothing, and each attacker's requests arrive in order.

**One demo-only trick:** every request carries `X-Forwarded-For` with a made-up visitor address, and the demo's
Nginx is set to believe it (`set_real_ip_from 0.0.0.0/0` in `nginx.conf`). That lets one laptop play many visitors.
Never copy that line to a real site. There, `set_real_ip_from` must name only your own load balancer or CDN.

## Options

Put overrides in `demo/.env`, which git ignores. Passwords take effect when the stack is first created; to
change them later, start fresh (`docker compose down -v`, which deletes the demo's data, then `up` again):

```bash
ADMIN_PASSWORD=something-longer-than-12
GROQ_API_KEY=gsk_...                   # with LLM_PROVIDER=groq: real AI triage instead of the offline one
LLM_PROVIDER=groq
NOTIFY_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...   # critical/high alerts reach your Discord
```

Stop with `docker compose down`, or `docker compose down -v` to also delete the data and start fresh.
Everything listens on 127.0.0.1 only.
