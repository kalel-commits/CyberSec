# ThreatLens

A RAG-powered SOC assistant for web attacks. It reads web server access logs, detects attacks from the **OWASP Top 10 (2025)**, and uses an LLM to triage each alert. The triage is grounded in a knowledge base of OWASP, MITRE ATT&CK and incident-response playbooks. The AI pipeline itself is hardened against the **OWASP Top 10 for LLM Applications (2025)**.

![Alert triage](docs/screenshot.png)

## How it works

```
access.log ─► parser ─► OWASP rule engine ─► alerts (SQLite)
                              │
                              └─ prompt-injection scan on attacker-controlled fields
analyst clicks "Run triage":
  alert ─► retrieval query (trusted fields only)
        ─► hybrid retrieval: BM25 + dense (fastembed/Qdrant), Reciprocal Rank Fusion
        ─► redact secrets ─► spotlight evidence ─► LLM (Ollama | Claude | offline)
        ─► output guard: schema, sanitising, citation + ATT&CK grounding, canary, no-downgrade
        ─► triage shown with sources ─► analyst confirms or dismisses
```

The rule engine decides **what** was detected. The LLM only explains and prioritises. That way, a manipulated or hallucinating model can't hide an attack.

## OWASP Top 10 (2025): what it detects

| Category | Detections |
|---|---|
| A01 Broken Access Control | Path traversal / LFI, SSRF (cloud metadata, internal hosts, `file://`) |
| A02 Security Misconfiguration | `.env`, `.git`, config backups, `actuator`, scanners |
| A03 Software Supply Chain Failures | Log4Shell / JNDI (incl. obfuscated forms) |
| A04 Cryptographic Failures | Passwords, tokens and API keys in URLs |
| A05 Injection | SQLi, XSS, OS command injection, web shells |
| A07 Authentication Failures | Brute force / credential stuffing, escalated when a login then succeeds |
| A08 Software or Data Integrity Failures | Java / PHP deserialization payloads |
| A10 Mishandling of Exceptional Conditions | Bursts of 5xx errors (fuzzing) |

Each alert is mapped to MITRE ATT&CK techniques (T1190, T1110, T1505.003, T1059.004 …). Detections that got a successful response (2xx) are escalated in severity.

## OWASP Top 10 for LLM Applications (2025): how the AI is defended

| Risk | Defence | Code |
|---|---|---|
| LLM01 Prompt Injection | Pattern scan of log fields; random-delimiter spotlighting; model can't downgrade an alert that carried injection | `guard/injection.py`, `guard/output.py` |
| LLM02 Sensitive Info Disclosure | Secrets/PII redacted before the model sees evidence and in output; local model by default | `guard/redact.py` |
| LLM03 Supply Chain | Pinned dependencies, `pip-audit` in CI, ONNX embedding model | `.github/workflows/ci.yml` |
| LLM04 Data & Model Poisoning | SHA-256 manifest of the knowledge base; tampered files are refused | `guard/integrity.py` |
| LLM05 Improper Output Handling | JSON-schema validation, HTML/link stripping, React escaping | `guard/output.py` |
| LLM06 Excessive Agency | No tools with side effects; only an analyst closes an alert | `api.py` `/decision` |
| LLM07 System Prompt Leakage | Per-request canary token; output containing it is discarded | `pipeline.py` |
| LLM08 Vector & Embedding Weaknesses | Retrieval query built from trusted fields only, so attackers can't steer retrieval; corpus integrity | `pipeline.retrieval_query` |
| LLM09 Misinformation | Citations must be retrieved docs; ATT&CK IDs must exist in the KB; disagreement with the rule engine lowers confidence | `guard/output.py` |
| LLM10 Unbounded Consumption | Per-client rate limits, upload cap, evidence caps, timeouts, max tokens | `api.py`, `config.py` |

## Results

From `backend/eval/run_eval.py` on hand-labelled datasets in `backend/eval/datasets/`:

| Metric | Value |
|---|---|
| Detection precision / recall / F1 (66 requests) | 95.8% / 100% / 97.9% |
| Retrieval hit@3 / MRR@5, BM25 only | 92% / 83.3% |
| Retrieval hit@3 / MRR@5, hybrid (BM25 + dense) | 96% / 92% |
| Prompt-injection detection / false-positive rate (16 + 16 strings) | 100% / 0% |

The datasets are small and written by the author. Treat these as regression numbers, not benchmark claims. Path traversal's lower precision comes from double labels: `cat /etc/passwd` inside command injection also matches the traversal rule.

## Run it

Requirements: Python 3.11+, Node 20+, and optionally [Ollama](https://ollama.com).

```bash
# backend
cd backend
python -m venv .venv && .venv/Scripts/activate      # Windows; use source .venv/bin/activate on Linux/macOS
pip install -r requirements-dev.txt
uvicorn threatlens.api:app --port 8000

# frontend (second terminal)
cd frontend
npm install
npm run dev        # http://localhost:5173
```

Or run `npm run build` once, and the backend serves the UI at http://127.0.0.1:8000.

Choose the model in `.env` (see `.env.example`):

- `LLM_PROVIDER=ollama`: local and free; logs never leave the machine. Run `ollama pull qwen3.5` first.
- `LLM_PROVIDER=anthropic`: Claude (`claude-opus-5-5`) with JSON-schema output. Authenticate with `ant auth login` or set `ANTHROPIC_API_KEY`.
- `LLM_PROVIDER=offline`: no model; triage built from rules and retrieved playbooks.

If the model is unreachable or a guard blocks its output, ThreatLens falls back to the offline triage and tells the analyst why.

## Tests and evaluation

```bash
cd backend
pytest -q                          # 40 tests: parser, rules, every guard, RAG, API
python eval/run_eval.py            # writes eval/results.json (shown in the UI)
python -m threatlens.guard.integrity --write   # after an intended knowledge-base edit
```

## Project layout

```
backend/threatlens/
  ingest/parser.py        combined log format, recursive URL decoding
  detect/owasp_rules.py   OWASP Top 10 signatures + brute-force / error-burst correlation
  rag/corpus/*.json       40 docs: OWASP Web, OWASP LLM, MITRE ATT&CK, playbooks (+ manifest)
  rag/index.py            BM25 + fastembed/Qdrant, Reciprocal Rank Fusion
  guard/                  injection, redact, integrity, output
  llm/                    prompts, Ollama and Claude providers
  pipeline.py             retrieve -> redact -> spotlight -> generate -> validate
  api.py                  FastAPI
backend/eval/             datasets and evaluation runner
frontend/src/             React + TypeScript, plain CSS
data/samples/access.log   53-line demo log with 14 attack types
```

## Roadmap

- Sigma rule export for confirmed alerts (detection-as-code)
- Ingest from Wazuh / Elastic, and replay of Atomic Red Team telemetry
- RAGAS faithfulness scoring for LLM triage
- MCP server exposing search and triage as tools
