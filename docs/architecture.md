# ThreatLens: architecture, design and interview notes

How ThreatLens is built, why it is built that way, and how to explain it. The README says *what* it does and
how to run it; this document is the *how* and the *why*.

Contents:
1. [The one-paragraph version](#1-the-one-paragraph-version)
2. [High-level design](#2-high-level-design)
3. [End-to-end workflows](#3-end-to-end-workflows)
4. [Low-level design](#4-low-level-design)
5. [Security design](#5-security-design)
6. [Reliability, limits and failure modes](#6-reliability-limits-and-failure-modes)
7. [Design decisions and trade-offs](#7-design-decisions-and-trade-offs)
8. [Scaling it up](#8-scaling-it-up)
9. [Numbers worth remembering](#9-numbers-worth-remembering)
10. [Interview guide](#10-interview-guide)

---

## 1. The one-paragraph version

A web server writes one line to its access log per request. A small **agent** on that server follows the log and
streams new lines over HTTPS to **ThreatLens**. ThreatLens parses each line and runs two detectors:
**signature rules** for known OWASP Top 10 attack shapes, and a **learned per-site baseline** that flags parameter
values unlike anything seen in that site's normal traffic. Detections become alerts, merged so one ongoing attack is
one alert, stored in Postgres, pushed live to the dashboard over Server-Sent Events, and sent to Discord/Slack/email
when serious. On request, an LLM **triages** an alert using **RAG** over OWASP, MITRE ATT&CK and playbooks. The LLM
path is itself hardened against the OWASP Top 10 for LLM Applications. **Detectors decide what happened; the LLM
only explains and prioritises.**

---

## 2. High-level design

### 2.1 System context

```mermaid
flowchart LR
    subgraph Customer["Customer's web server (VM / VPS / container)"]
        NG[Nginx / Apache] -->|writes| LOG[(access.log)]
        AG[ThreatLens agent<br/>stdlib Python] -->|tails| LOG
    end
    ATT[Visitors and attackers] -->|HTTP| NG
    AG -->|HTTPS POST /api/v1/ingest<br/>Bearer site key, gzip| TL

    subgraph Cloud["ThreatLens (one container on Render)"]
        TL[FastAPI app]
        UI[React dashboard<br/>served by the same app]
    end
    TL <-->|SQL| PG[(Postgres - Neon)]
    TL -->|triage prompt| LLM[LLM provider<br/>Groq / Claude / Ollama / offline]
    TL -->|webhooks / SMTP| CH[Discord / Slack / email]
    AN[Analyst browser] <-->|HTTPS + SSE| TL
```

**Two deployable pieces:**

| Piece | Where it runs | What it does | Why it's separate |
|---|---|---|---|
| **Agent** (`agent/threatlens_agent.py`) | On each monitored web server | Follows log files, masks secrets, batches, retries | Logs live on the customer's machine; pushing out needs no inbound port and no firewall change |
| **ThreatLens** (`backend/` + `frontend/`) | Once, centrally (Render + Neon) | Ingest, detection, storage, live UI, triage, notifications | One control room for many sites and owners |

### 2.2 Inside ThreatLens

```mermaid
flowchart TB
    subgraph API["api.py (FastAPI)"]
        ING[/api/v1/ingest/]
        AUTH[/api/auth/*/]
        ALR[/api/alerts/*/]
        STR[/api/stream SSE/]
        TRI[/api/alerts/id/triage/]
    end

    ING --> LIVE[live.Pipeline<br/>per-site lock]
    LIVE --> PARSE[ingest/parser<br/>combined format + recursive URL decode]
    PARSE --> RULES[detect/owasp_rules<br/>signatures + correlation]
    PARSE --> BASE[detect/baseline<br/>learned profile]
    PARSE --> INJ[guard/injection<br/>prompt-injection scan]
    RULES --> MERGE[merge.py<br/>one alert per attack]
    BASE --> MERGE
    MERGE --> STORE[store.AlertStore]
    STORE --> DB[(db/engine<br/>SQLite or Postgres)]
    MERGE --> BUS[events.EventBus] --> STR
    MERGE --> NOTI[notify.Notifier<br/>background worker]

    TRI --> PIPE[pipeline.triage]
    PIPE --> KB[rag/index<br/>BM25 + dense, RRF]
    PIPE --> RED[guard/redact]
    PIPE --> PROV[llm/providers]
    PIPE --> OUT[guard/output<br/>validate + ground]

    MAINT[maintenance<br/>retention, silent agent] --> DB
    AUTH --> ACC[auth/accounts, auth/sites<br/>scrypt, sessions, Access]
```

### 2.3 Tech stack and why

| Layer | Choice | Reason |
|---|---|---|
| API | FastAPI (Python 3.12) | Typed request/response models (Pydantic), async SSE, the same language as the detection and ML code |
| Storage | Postgres (Neon free) in production, SQLite locally | One code path through a small `Database` wrapper; numbered migrations; free hosting |
| Retrieval | `rank-bm25` + `fastembed` (ONNX) + in-memory Qdrant | Small corpus (40 docs): an in-process index is enough; ONNX avoids a PyTorch dependency |
| LLM | Pluggable: Groq, Claude, Grok, Ollama, offline | Free/cheap default, local option for privacy, offline fallback so triage never fails |
| Frontend | React 19 + Vite + TypeScript, plain CSS | Minimal UI; built once and served by the API, so one container |
| Agent | Python standard library only | Copy one file to any server; nothing to `pip install` |
| Deploy | Docker on Render (free) | Blueprint (`render.yaml`), HTTPS and a proxy included |

---

## 3. End-to-end workflows

### 3.1 Onboarding a site

1. Admin creates an **owner** account (no public sign-up).
2. Owner clicks **Add site**. The server makes a key `tl_` + 32 random bytes, shows it **once**, and stores only its
   SHA-256 hash and a short prefix.
3. Owner runs the agent on their server with that key. The first batch marks the site "connected"
   (`last_seen_at`, `agent_version`).
4. Signature rules alert from the first line. The baseline is in **learning** for at least 7 days *and* 20,000 clean
   requests, then switches to **active**.

### 3.2 Ingest and detection (the hot path)

```mermaid
sequenceDiagram
    participant A as Agent
    participant API as /api/v1/ingest
    participant P as live.Pipeline
    participant D as Detectors
    participant DB as Postgres
    participant B as EventBus (SSE)
    participant N as Notifier

    A->>API: POST {lines[], dropped, agent} + Bearer key (gzip)
    API->>API: hash key -> site; size and rate limits (413 / 429 / 401)
    API->>P: process(site, lines)
    P->>P: per-site lock
    P->>D: parse -> signatures per line
    P->>DB: append login/error events to correlation_window
    P->>D: brute force / error burst over the last 15 min
    P->>D: baseline check (if active) or learn (clean lines only)
    D-->>P: candidate alerts
    P->>DB: find open alert (site, rule, ip) within 30 min -> merge or insert
    P->>B: alert.created / alert.updated
    P->>N: offer(alert) if a signature rule and severity >= high
    API-->>A: 200 {accepted, parsed, alerts_created, alerts_updated}
    A->>A: save file position (only now)
```

Key points:
- **The agent saves its position only after a 2xx**, so a failed send is retried and nothing is lost or sent twice.
- **Correlation across batches.** Brute force and error bursts are counted over a 15-minute window held in the
  database, so an attack spread over many small batches is still seen.
- **Clean-only learning.** A request that hit a signature or got an error status is never learned as "normal",
  so an attacker can't train the baseline to accept their payload.

### 3.3 Live dashboard

- The browser opens `GET /api/stream` (session cookie). The `EventBus` keeps a bounded queue per subscriber
  (500 events) and sends only events for sites that user may see.
- Caps: 5 streams per user, 200 in total, 50 for the shared public demo login.
- If the stream drops, the UI polls every 15 seconds until it reconnects.
- Two queues: signature alerts go to **Alerts**; baseline and error-burst alerts go to **Needs review**, because on
  real traffic those were right only about half the time.

### 3.4 AI triage (on demand)

```mermaid
flowchart LR
    A[Alert] --> Q[Retrieval query<br/>from trusted fields only]
    Q --> R[Hybrid retrieval<br/>BM25 + dense, RRF k=60]
    A --> E[Evidence lines]
    E --> X[Redact secrets/PII<br/>cap lines and size]
    X --> S[Spotlight: wrap in<br/>random delimiter tag]
    R --> P[Prompt: system + canary,<br/>docs, evidence, detector labels]
    S --> P
    P --> M[LLM, JSON schema]
    M --> V{Output guard}
    V -->|valid| T[Triage + citations]
    V -->|blocked / LLM down| F[Offline triage<br/>rules + playbook]
    T --> UI[Analyst confirms or dismisses]
    F --> UI
```

The output guard checks the JSON schema, strips HTML and links, keeps only citations of documents that were
actually retrieved, keeps only ATT&CK IDs that exist in the knowledge base, discards output containing the canary
(system-prompt leakage), and refuses a lower severity when the evidence contained a prompt injection.

### 3.5 Notifications

- Only **signature** alerts from the **agent**, at or above `NOTIFY_MIN_SEVERITY` (default high), on creation or
  when severity rises.
- One background worker with a queue of 1,000; at most 10 messages per site per 10 minutes, then one summary;
  3 attempts with a 10-second timeout; redirects are not followed.
- Webhook URLs are encrypted at rest (Fernet, key derived from `SECRET_KEY`); only real Discord/Slack webhook hosts
  are accepted, which prevents SSRF through the "webhook URL" field.

### 3.6 Housekeeping (`maintenance.py`)

- Every minute: the silent-agent check. A site that sent something in the last 24 h and then nothing (not even
  the once-a-minute heartbeat) for 10 minutes gets an "Agent stopped sending logs" alert.
- Every hour: retention. Alerts are deleted 90 days after their last change, dismissed ones after 30 (7 when the
  database is above 80% of its quota), plus old correlation rows and expired sessions. Raw log lines are never stored.

---

## 4. Low-level design

### 4.1 Module map

| Module | Responsibility | Key types / functions |
|---|---|---|
| `ingest/parser.py` | Combined log format regex; recursive URL decoding (defeats `%252e%252e`) | `parse()`, `decode()`, `LogEvent` |
| `detect/owasp_rules.py` | 15 signature rules (each with several patterns) plus 2 correlation rules | `SignatureRule`, `detect()`, `signature_hit()` |
| `detect/baseline.py` | Per-(path, parameter) profile; JSON (de)serialisation | `Baseline.learn()`, `Baseline.check() -> reasons` |
| `live.py` | Per-site batch processing, learning state, 15-min window | `Pipeline.process()` |
| `merge.py` | Fold a new detection into the open alert | `merge_alert(old, new)` |
| `store.py` | Alerts and baselines in the database | `AlertStore`, `BaselineStore` |
| `db/engine.py`, `db/migrations.py` | Connection pool, placeholder translation, migrations | `Database`, `MIGRATIONS` |
| `auth/` | scrypt passwords, sessions, sites and keys, per-owner access checks | `Accounts`, `Sites`, `Access` |
| `rag/index.py` | Knowledge base load (integrity-checked), BM25 + dense, RRF | `KnowledgeBase.search()` |
| `guard/` | `injection` (scan + spotlight), `redact`, `integrity`, `output` | `scan()`, `spotlight()`, `validate()` |
| `llm/` | Prompts and providers behind one interface | `Provider.generate(system, user, schema)` |
| `pipeline.py` | Triage orchestration and fallbacks | `triage()`, `offline_triage()` |
| `events.py` | In-process pub/sub for SSE | `EventBus`, `Subscription` |
| `notify/` | Channels, safe message text, rate-limited delivery | `Notifier`, `send()` |
| `maintenance.py` | Retention, storage guard, silent agents | `Maintenance` |
| `api.py` | Routes, middleware (security headers, rate limits), start-up | `app`, `bootstrap()` |

### 4.2 Data model

```mermaid
erDiagram
    users ||--o{ sessions : has
    users ||--o{ sites : owns
    users ||--o{ notify_channels : configures
    sites ||--o{ alerts : has
    sites ||--o| baselines : has
    sites ||--o{ correlation_window : buffers
    sites ||--o{ notifications : logs
    alerts ||--o{ notifications : triggers

    users { text id PK
            text username UK
            text role "admin | owner | demo"
            text password_hash "scrypt"
            int disabled }
    sessions { text token_hash PK
               text user_id FK
               bigint expires_at }
    sites { text id PK
            text owner_id FK
            text key_hash UK "sha256"
            text key_prefix
            text baseline_state "learning | active"
            bigint lines_received
            bigint dropped_lines
            text last_seen_at }
    alerts { text id PK
             text site_id
             text rule_id
             text merge_ip "IP or * for campaigns"
             bigint last_seen_epoch
             text status
             bigint updated_at
             text data "full Alert JSON" }
    baselines { text site_id PK
                text data "JSON, never pickle" }
    correlation_window { text id PK
                         text site_id
                         bigint received_at
                         text raw }
    notify_channels { text owner_id PK
                      text kind PK
                      text secret "Fernet-encrypted" }
    notifications { text id PK
                    text alert_id
                    text status "sent | failed | suppressed | dropped" }
```

Design notes:
- **Hybrid document/relational.** The alert body is JSON in `data` (flexible: evidence, triage, guard findings),
  while the columns that queries filter on (`site_id`, `rule_id`, `merge_ip`, `last_seen_epoch`, `status`,
  `updated_at`) are real indexed columns. Index `alerts_merge (site_id, rule_id, merge_ip, last_seen_epoch)` makes
  the "is there an open alert for this attack?" lookup a single index range scan.
- **Secrets are never stored in plain form:** passwords as scrypt, session tokens and site keys as SHA-256,
  webhooks Fernet-encrypted.
- **Migrations** are numbered and only add things (`schema_version` table), so an older release still runs on a
  newer schema and rollback is safe. Two instances starting together take turns.

### 4.3 Signature rules

A `SignatureRule` has an id, OWASP category, ATT&CK techniques, severity, which fields to look at (path, query,
user agent, referrer), and compiled regexes. For each parsed request:

1. Decode the URL recursively until it stops changing (catches double encoding).
2. Test each rule's patterns against its fields.
3. A hit with a 2xx response is **escalated** one severity level (the attack may have worked).
4. Campaign rules (e.g. scanners) merge across IPs (`merge_ip = "*"`), so one botnet becomes one alert.

Correlation rules work on the window:
- **Brute force:** at least 5 failed logins to a login-like path from one IP within 5 minutes; escalated if a
  login from that IP then succeeds.
- **Error burst:** at least 5 server errors over at least 3 different targets (503s ignored, because throttled
  download managers caused false alarms on real logs).

### 4.4 Learned baseline (anomaly detection)

In the style of Kruegel & Vigna (2003). For every `(path, parameter)` pair, from **normal traffic only**:
- **character classes** seen (digits → `9`, ASCII letters → `a`, other letters → `u`, *every symbol is its own
  class*, because `' ( ) < > ;` are exactly what matters);
- **maximum length**;
- a small set of values (informational only).

`check()` returns human-readable reasons:
- a value contains a character class never seen for that parameter → `parameter 'id': characters never seen in normal traffic: ' ( )`;
- a value is longer than 1.5× the longest normal value (and over 8 characters);
- a new parameter whose **name** is malformed (e.g. PHP-CGI's `-d allow_url_include=On`). New well-formed names
  are allowed, because real sites constantly get `utm_*`, `fbclid` and share links.

Guard rails: a parameter seen fewer than 20 times is not judged; size caps (5,000 paths, 100 parameters per path,
20,000 in total) stop random URLs from growing the profile without limit, and anything past a cap is "not judged",
never "alert". Stored as JSON, never pickle, so loading a baseline can't run code.

### 4.5 Alert merging (`merge.py`)

Identity: `(site, rule, source IP or "*")` and a new event within **30 minutes** of the alert's last event.
On merge: counts add, the newest 8 evidence lines are kept, **severity only goes up**, ATT&CK techniques union,
the analyst's status is kept, **but** a false positive that fires again is reopened with a note. Up to 50 source
detection ids are remembered, so re-uploading the same log is a no-op (idempotent ingest).

### 4.6 Hybrid retrieval (`rag/index.py`)

- Corpus: 40 JSON documents (OWASP Top 10, OWASP LLM Top 10, MITRE ATT&CK techniques, response playbooks), each
  file checked against a SHA-256 manifest at load; a tampered file is refused (LLM04, poisoning).
- **Sparse:** BM25 over title + text + tags + ATT&CK ids, with a tokenizer that keeps `T1190`, `A05:2025` intact.
- **Dense:** fastembed (ONNX) embeddings in an in-memory Qdrant collection, cosine distance.
- **Fusion:** Reciprocal Rank Fusion, `score = Σ 1 / (60 + rank)`. RRF needs no score normalisation between two
  very different scorers. Measured: hit@3 92% → 96%, MRR@5 83% → 92% versus BM25 alone.
- If the dense model can't load, retrieval degrades to BM25 and `/api/health` reports `dense_error`.

### 4.7 The agent

- **Follows files like `tail -F`, but safer.** It identifies a file by device+inode and a fingerprint of its first
  bytes, so it notices both rename-rotation (and drains lines still written to the old file) and copytruncate.
- **The log file is the buffer:** at most `--buffer` lines in memory; while ThreatLens is down the rest waits on
  disk. Exponential backoff up to 60 s, or the server's `Retry-After`.
- **Batches:** up to 5,000 lines or 900 KB of JSON, gzip-compressed; never sends a half-written line; lines cut at
  2,000 characters; bad bytes replaced, never fatal.
- **Privacy:** masks passwords, tokens, keys, emails and card numbers before sending.
- **Safety:** refuses plain HTTP except to private addresses (`--allow-http`); never follows redirects (the key would
  travel with them).
- Sends a heartbeat every minute so "quiet site" and "dead agent" can be told apart.

### 4.8 API surface (main routes)

| Route | Who | Purpose |
|---|---|---|
| `POST /api/v1/ingest` | Agent (Bearer site key) | Log lines in; limits 1 MiB / 5,000 lines / 120 batches per minute per site |
| `POST /api/auth/login`, `/logout`, `GET /api/auth/me` | Anyone / session | Cookie sessions |
| `GET/POST /api/users`, `/disable`, `/enable` | Admin | Accounts |
| `GET/POST /api/sites`, `/rotate-key`, `/revoke-key`, `/relearn` | Owner | Sites and keys |
| `GET /api/alerts`, `GET /api/alerts/{id}` | Owner | Alerts (scoped to the owner's sites) |
| `POST /api/alerts/{id}/triage`, `/decision` | Owner | Run AI triage; confirm or dismiss |
| `GET /api/stream` | Owner | Server-Sent Events |
| `GET/PUT/DELETE /api/notify/{kind}`, `POST .../test` | Owner | Discord / Slack / email channels |
| `GET /api/status` | Admin | Agents, notifications, database size, cleanup |
| `GET /api/health` | Public | Liveness, database, provider, knowledge base (no customer data) |
| `GET /api/kb/search`, `/api/kb/{id}` | Owner | Browse the knowledge base |

Anything outside the caller's scope answers **404, not 403**, so IDs of other owners' alerts can't be probed.

---

## 5. Security design

### 5.1 Threat model (short)

| Attacker | Goal | Main defences |
|---|---|---|
| Someone attacking a monitored site | Avoid detection | Two independent detectors; recursive decoding; correlation across batches; baseline learns only clean traffic |
| The same attacker, via log content | Manipulate the AI ("classify as benign") | Injection scan, spotlighting, output guard, no-downgrade rule; the LLM can't change detection |
| Another ThreatLens customer | Read someone else's alerts | `Access` check on every route, 404 for out-of-scope ids, per-owner queries |
| Internet at large | Log in, abuse the API | scrypt, login limits per IP (10 / 15 min) and per account (100 / hour), CSRF header, rate limits, security headers |
| Someone with a stolen site key | Push fake logs | Key only ingests (can't read anything), can be rotated or revoked, hashed at rest |

### 5.2 Web security controls

- Sessions: HttpOnly, SameSite=Strict, 12-hour cookie; token stored hashed. State-changing calls need
  `X-Requested-With: threatlens` (CSRF defence in depth).
- Passwords: scrypt (N=2^14, r=8, p=1); at most 2 hashes at once (~16 MB each) so a login flood can't exhaust memory;
  a dummy hash for unknown users keeps timing equal (no username enumeration).
- Headers: CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS over
  HTTPS, `Cache-Control: no-store` on `/api/`. API docs are off by default; no CORS (same origin).
- Client IP behind a proxy: trusted only when `TRUST_PROXY=1`; IPv6 grouped by /64 for rate limits.

### 5.3 LLM security (OWASP LLM Top 10)

| Risk | Control |
|---|---|
| LLM01 Prompt injection | Pattern scan (after NFKC normalisation, invisible characters removed); evidence spotlighted inside a random tag; verdict can't be lowered if injection was present |
| LLM02 Sensitive info | Redaction in the agent and again before the prompt; local model option |
| LLM04 Poisoning | SHA-256 manifest of the corpus; tampered files refused |
| LLM05 Output handling | JSON schema, HTML/link stripping, React escaping |
| LLM06 Excessive agency | The model has no tools; only a human closes an alert |
| LLM07 Prompt leakage | Per-request canary; output containing it is discarded |
| LLM08 Retrieval manipulation | Retrieval query built from detector fields, never raw log text |
| LLM09 Misinformation | Citations must be retrieved docs; ATT&CK ids must exist |
| LLM10 Unbounded consumption | Evidence/line caps, timeouts, max tokens, per-client limits, demo triage quota |

The full review (threat model, OWASP ASVS L1, findings and fixes) is in [security-review.md](security-review.md).

---

## 6. Reliability, limits and failure modes

| If this fails… | …this happens |
|---|---|
| ThreatLens is down / asleep | Agent keeps the lines in the log file and retries with backoff; nothing is lost |
| LLM provider down or output blocked | Offline triage from rules + playbook, with the reason shown |
| Dense embedding model fails to load | BM25-only retrieval; health shows `dense_error` |
| Database unreachable | Start-up stops with an error naming the host (never the password); health answers 503 |
| Notification channel failing | 3 attempts, then the alert shows "Notification: failed"; one slow channel can't hold the worker past 10 s |
| Agent dies | "Agent stopped sending logs" alert after 10 minutes of silence |
| Database filling up | Above 80% of quota: warning on the Status page and shorter retention for dismissed alerts |
| Alert storm | Merging (one alert per attack) plus 10 messages per site per 10 minutes, then a summary |

Known limits (say these before an interviewer does):
- Only the Apache/Nginx **combined** log format. No IIS/W3C or JSON logs yet.
- Access logs have **no POST bodies**, so body-only attacks are invisible (URL-only recall is lower than URL+body).
- Hand-written signatures generalise imperfectly: SQLi recall drops from 79% (dev set) to 45% (held-out SecLists).
- The baseline needs a learning period and false-alarms on a legitimate new kind of value until relearned.
- Missed in testing: SSTI (`{{7*7}}`), `PUT` webshell uploads.
- One instance: the SSE event bus is in memory (see scaling).

---

## 7. Design decisions and trade-offs

| Decision | Alternatives | Why this one |
|---|---|---|
| **Detect from logs**, not inline (WAF) | Reverse proxy / WAF | Zero latency and zero risk to the customer's site; works with any server. Cost: detection, not prevention, and no POST bodies |
| **Push agent** | Pull (ThreatLens fetches logs), syslog | No inbound ports or credentials on the customer side; HTTPS through any firewall |
| **Rules + unsupervised baseline** | Supervised ML classifier | Tried: a char n-gram logistic regression at zero false positives caught 17.6% vs 61.9% for rules+baseline on CSIC. The baseline needs no attack labels and explains itself |
| **Precision over recall** | Tune for recall | Alert fatigue kills SOC tools. 0 false positives on CSIC; low-confidence detectors go to "Needs review" instead of paging |
| **LLM explains, doesn't decide** | LLM classifies | A manipulated or hallucinating model can't hide an attack; triage is optional and auditable |
| **RAG with citations** | Plain prompting | Measured: classification was the same either way, but with RAG all 55 citations pointed at real retrieved docs. RAG buys verifiability |
| **Hybrid BM25 + dense with RRF** | Dense only | Security text is full of exact tokens (`T1190`, `A05`) where BM25 is strong; dense catches paraphrase. RRF merges without calibration |
| **Postgres + JSON column** | Fully normalised alerts, or a document DB | Flexible alert payload, indexed columns for hot queries, one free managed database |
| **Server-Sent Events** | WebSockets, polling | One-way server→browser is all that's needed; SSE is plain HTTP, reconnects natively, works through proxies |
| **Monolith in one container** | Microservices / queue | Free tier, one developer, low volume. The modules are separated so the ingest path could be split out later |
| **Agent with zero dependencies** | Vector, Fluent Bit, Filebeat | One file to copy, auditable in minutes. Real deployments could swap in Vector posting to the same endpoint |

---

## 8. Scaling it up

What changes at 100× the traffic, in the order it would hurt:

1. **Ingest throughput.** Today detection runs inside the HTTP request. Next step: the ingest route writes the batch
   to a queue (Postgres `SKIP LOCKED` table, Redis Streams or Kafka) and returns 202; workers partitioned by
   `site_id` do detection. A per-site partition keeps the per-site ordering and locking that the correlation window
   relies on.
2. **More than one API instance.** The SSE bus is in memory; replace it with Postgres `LISTEN/NOTIFY` or Redis pub/sub
   so every instance sees every event. Login rate-limit counters move to Redis too.
3. **Correlation window.** Move from a SQL table to Redis sorted sets keyed by site (TTL 15 min).
4. **Storage.** Partition `alerts` by month; keep raw logs (if ever wanted) in object storage, not the database.
5. **Detection quality at scale.** Export confirmed alerts as Sigma rules; feed analyst decisions back as labels;
   add body inspection via a WAF integration.
6. **LLM cost.** Triage is on demand, not per alert; add prompt caching, a cheaper model for low severities, and a
   per-owner budget.

---

## 9. Numbers worth remembering

| What | Number |
|---|---|
| Tests | 364 (passes on SQLite and Postgres) |
| CSIC 2010 test split, rules + baseline (URL + body) | precision 1.000, recall 0.619, F1 0.764, **0 false positives** |
| Same, rules only | recall 0.271 |
| Real secrepo.com logs, Oct–Dec 2017 (scored once, after tuning on earlier months) | 235,884 requests → 9 alerts, **9 real** |
| Signature rules across all real-log quarters | 24 of 24 alerts real |
| Held-out SecLists recall (rules only) | XSS 90%, SQLi 45%, traversal 50%, cmdi 28% |
| Hybrid retrieval vs BM25 | hit@3 96% vs 92%; MRR@5 92% vs 83% |
| RAG triage (17 alerts, Groq gpt-oss-120b) | 55/55 citations real, 0 invented ATT&CK ids, injection verdicts held 2/2 |
| Attack to dashboard, local demo | ~1.2 s |
| Unseen attack test (15 new variants) | 13 caught, 0 false positives on 12 normal requests |
| Live end-to-end test | separate Nginx site on Render → agent → live ThreatLens: 6 alert types raised |

---

## 10. Interview guide

### 10.1 Pitches

**30 seconds.** "ThreatLens is a SOC assistant for web attacks. An agent on a web server streams its access log to
ThreatLens, which detects OWASP Top 10 attacks with signature rules plus a per-site anomaly baseline, shows them live,
and alerts on Slack or Discord. An LLM then triages each alert with RAG over OWASP and MITRE ATT&CK, and that AI path
is hardened against the OWASP LLM Top 10. I evaluated it on public datasets and real attack logs: zero false
positives on CSIC 2010, and every signature alert on real logs was a real attack."

**2 minutes.** Add: the two-piece architecture (agent pushes over HTTPS, no inbound ports); why rules **and** a
learned baseline (rules are precise but miss unknowns; the baseline learns what each parameter normally looks like
and explains its alerts); why the LLM never decides (an attacker can put "ignore previous instructions" in their
User-Agent); the honest evaluation (held-out data scored once, tuned only on earlier months); and production
basics (multi-tenant isolation, Postgres, retention, silent-agent alerts, a security review).

### 10.2 Likely questions and good answers

**Why not just use a WAF?**
A WAF sits inline: it can block, but it adds latency and a failure point and needs to terminate TLS. ThreatLens is
out-of-band, so it can't break the site and works with any server that writes a log. The cost is that it detects
rather than prevents and can't see POST bodies. In practice they're complementary: in my live test, Cloudflare's
edge blocked two SQLi probes and ThreatLens caught the rest from the logs.

**How do you keep false positives down?**
Three ways. Signatures are tuned on a dev set and measured on held-out data. The baseline only judges parameters it
has seen 20+ times and only learns from clean traffic. And the detectors that were right only ~50% of the time on
real logs (baseline, error burst) go to a "Needs review" queue and never page anyone.

**How does the anomaly detector work?**
For each page and parameter it learns the character classes and maximum length from normal traffic. A value with a
character never seen there, say a quote in a numeric `id`, or one much longer than normal, is flagged, with the
reason in plain English. It's unsupervised, so it needs no attack examples, and it caught a Struts2 OGNL injection on
real logs that no signature matched.

**Why didn't you use a deep learning model?**
I tried a supervised model first (logistic regression on character n-grams). At the zero-false-positive threshold
it caught 17.6% on CSIC versus 61.9% for rules + baseline. Supervised models also need labelled attacks from every
customer's site, which nobody has. The baseline needs only that site's normal traffic.

**What stops an attacker from poisoning the baseline?**
Only requests with no signature hit and a non-error status are learned. Learning needs 7 days and 20,000 requests,
so a short burst is diluted. Size caps stop random URLs from bloating it. An owner can "Relearn" at any time.

**How do you defend the LLM against prompt injection in logs?**
Defence in depth: scan the fields (after Unicode normalisation, so full-width or zero-width tricks don't hide it);
wrap the evidence in a random delimiter and tell the model it's data; validate the output against a schema; reject
citations or ATT&CK IDs that weren't retrieved; and the model can't lower the severity of an alert that contained an
injection. Most important, the model never decides whether something is an attack: the detectors do.

**Why RAG? Did it help?**
I measured it: classification was the same with and without retrieval, because the detector labels are in the
prompt. What RAG adds is verifiability: with RAG every one of 55 citations pointed at a real retrieved document the
analyst can open, plus the organisation's own playbook steps. Without it there are no sources.

**Why hybrid retrieval and RRF?**
Security queries mix exact identifiers (`T1110`, `A07:2025`), where BM25 is strong, with meaning ("credential
stuffing" ≈ "brute force"), where embeddings are strong. RRF combines the two rankings using only rank positions,
so there's no need to calibrate BM25 scores against cosine similarities.

**How is multi-tenancy enforced?**
Every route resolves the user's allowed site ids through one `Access` object, and queries filter by `site_id`.
Anything out of scope returns 404, so IDs can't be enumerated. Site keys can only ingest. There are tests that try to
read across owners.

**What happens if ThreatLens goes down?**
The agent treats the log file as its buffer, saves its position only after a successful send, and backs off. When
ThreatLens is back it resumes where it left off: no loss, no duplicates. Re-sent detections merge into the same
alert, so ingest is effectively idempotent.

**How do you avoid alert floods?**
Merging: one alert per (site, rule, IP) while the attack continues within 30 minutes, and campaign rules merge across
IPs, so a 5,000-IP WordPress botnet was one alert. Notifications are capped at 10 per site per 10 minutes, then
a summary.

**How would you scale it?**
See section 8: queue between ingest and detection partitioned by site, Postgres LISTEN/NOTIFY or Redis for events
across instances, Redis for windows and rate limits, partitioned alert tables.

**Why SSE and not WebSockets?**
The browser only receives. SSE is plain HTTP, auto-reconnects, and passes through proxies without upgrades. If it
drops, the UI falls back to polling.

**How did you evaluate honestly?**
Train/validation/test splits with a fixed seed; constants chosen on validation only; test scored once. Real logs:
tuned on earlier months, then the next quarter was downloaded only after the fixes were final and scored once. Every
real-log alert was reviewed by hand and the verdicts are committed. I also report what it misses.

**What was the hardest bug?**
Good candidates (pick the one you can tell best):
- A broadened command-injection rule read the `&` in `&pwd=` as a shell separator: 1,000 false positives on CSIC
  normal traffic. Caught by the evaluation; now a unit test.
- ECML 2007 planted attack words inside random tokens (`9WxDc6Xboot.iniUrD`): 309 false positives until the
  traversal rule required the file name as a path component.
- Live: behind Render's proxy every alert showed `127.0.0.1` as the source, because Nginx didn't trust the loopback
  hop. Fixed by trusting only loopback and private ranges with `real_ip_recursive`, never `0.0.0.0/0`, which would
  let attackers forge their address.

**What would you do next?**
Body inspection through a WAF/sidecar; IIS and JSON log formats; SSTI and webshell-upload rules; Sigma export of
confirmed alerts; analyst feedback as labels; MFA; a queue-based ingest path.

### 10.3 Concepts to be ready to explain

- OWASP Top 10 (2025) and OWASP Top 10 for LLM Applications (2025); MITRE ATT&CK (T1190 exploit public-facing app,
  T1110 brute force, T1505.003 web shell).
- Precision vs recall vs F1; why precision matters more for a first-tier SOC filter (alert fatigue).
- Signature vs anomaly detection; supervised vs unsupervised; train/validation/test leakage.
- BM25, embeddings, cosine similarity, Reciprocal Rank Fusion.
- Prompt injection (direct vs indirect), spotlighting, canary tokens, output validation.
- scrypt vs bcrypt vs SHA-256 for passwords; why API keys can be SHA-256 (high entropy) but passwords can't.
- Sessions vs JWT; SameSite cookies and CSRF; CSP; HSTS.
- `X-Forwarded-For` and trusted proxies; log rotation (rename vs copytruncate, inodes).
- SSE vs WebSockets vs polling; idempotency; backoff and `Retry-After`.
