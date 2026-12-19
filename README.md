# ThreatTrace — Adaptive Cyber Threat Intelligence Agent

Hackathon theme: **AI Agents That Learn Using Hindsight** · Problem statement 5: *remember previous attack indicators, investigation outcomes and threat relationships, and connect new suspicious activity with historical evidence.*

ThreatTrace is a *defensive* SOC triage assistant. It takes a security alert, extracts indicators, **recalls related past investigations and analyst feedback from Hindsight**, asks a Groq-hosted LLM for a structured report, **retains** the result in Hindsight, and lets the analyst submit feedback that is also retained — so later alerts start with context. The analyst stays in control.

## Problem
Security alerts are usually triaged one at a time. The same IP, user or domain can appear across several alerts, but an AI assistant without memory treats each one as brand new and forgets what analysts already decided.

## Solution
A memory loop built on Hindsight:

```
alert → extract indicators → RECALL (Hindsight) → analyse (Groq + recalled context)
      → RETAIN investigation (Hindsight) → analyst verdict/note → RETAIN feedback → future RECALL
```

## Architecture
```
Browser (frontend/index.html)
   │  fetch /api/*
FastAPI backend (backend/app)
   ├─ indicators.py  regex IOC extraction (IPv4 validated, domains, URLs, emails, MD5/SHA1/SHA256, defang aware)
   ├─ memory.py      Hindsight adapter (official `hindsight-client`): retain + recall + connection check
   ├─ analysis.py    Groq via OpenAI-compatible API → structured JSON report (+ labelled fallback)
   └─ main.py        /api/investigate, /api/feedback, /api/health, /api/status, /api/samples
```

## Technology
Python 3.10+, FastAPI, Uvicorn, `hindsight-client` (official Hindsight Python SDK), `openai` SDK pointed at Groq, plain HTML/CSS/JS (no build step), pytest.

## How this maps to the problem statement
| Requirement | Implementation |
|---|---|
| Remember previous attack indicators | Extracted IPs, domains, URLs, emails and hashes are retained in Hindsight with every investigation |
| Remember investigation outcomes | Assessment and the analyst's verdict + correction are retained and recalled |
| Remember threat relationships | Each new alert is linked to recalled cases by **shared indicators**, shown in a "Threat relationships" view with any prior analyst verdict. Relationships are derived from recalled text; ThreatTrace does not build a separate threat graph |
| Connect new activity with historical evidence | Recall runs before every analysis; recalled context is fed to the report and displayed |
| Help the analyst | Evidence / assumptions / recommendations are separated; the analyst keeps the final decision |

## Features
- **Threat relationships:** shows which indicators in the new alert were seen before, in which case, and what the analyst decided.
- Indicator extraction with validation (rejects `999.1.1.1`, ignores `payload.exe`, handles `hxxp://x[.]test`).
- Real Hindsight **retain** (investigations, analyst feedback) and **recall** (before every analysis).
- Recalled items shown in the UI with type (investigation vs analyst feedback) and case ID.
- Structured report: summary, severity, threat assessment, evidence, assumptions, historical context, confidence + rationale, defensive actions, analyst review status.
- Indicators are always shown as **unverified**; the model is instructed never to call them confirmed malicious.
- Visible errors for bad keys, rate limits, timeouts and unreachable services; investigations still complete.
- Clearly labelled modes: **Hindsight-connected**, **LOCAL DEMO (not Hindsight)**, **Groq**, **FALLBACK DEMO (no LLM)**.

## How Hindsight is used
Uses the official SDK (`hindsight-client`), which calls `POST /v1/default/banks/{bank}/memories` (retain) and `POST /v1/default/banks/{bank}/memories/recall` (recall) with `Authorization: Bearer <key>`.

| Step | Hindsight call | Details |
|---|---|---|
| Before analysis | `recall(bank, query)` | Query built from extracted indicators; results passed to the LLM as *context, not proof* |
| After analysis | `retain(bank, content, document_id="investigation-<id>", tags=["investigation","case:<id>"], context, metadata)` | Readable text of alert, indicators, assessment |
| Analyst feedback | `retain(...)` with tags `analyst_feedback`, `case:<id>`, `verdict:<v>` | Verdict + correction, marked as taking precedence over the earlier automated output |
| Setup | `create_bank(bank, mission=…)` | Idempotent; failure is non-fatal |

The bank ID comes from `HINDSIGHT_BANK_ID`. See `docs/HINDSIGHT_EXPLANATION.md`.

**Local demo mode** (no `HINDSIGHT_API_KEY`) keeps a session-only list so the UI can be tried offline. It is labelled in the UI and API as *not Hindsight*, never reports `stored: true`, and is lost on restart.

## Installation (Windows, PowerShell)
```powershell
cd ThreatTrace\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env                      # add your keys (see below)
```
macOS/Linux: `source .venv/bin/activate` and `cp .env.example .env`.

## Environment variables (`backend/.env`, never commit)
| Variable | Purpose | Default |
|---|---|---|
| `GROQ_API_KEY` | Groq key. Empty → labelled fallback report | – |
| `GROQ_MODEL` | Groq model id | `openai/gpt-oss-120b` |
| `GROQ_BASE_URL` | OpenAI-compatible endpoint | `https://api.groq.com/openai/v1` |
| `GROQ_TIMEOUT_SECONDS` | LLM timeout | `45` |
| `HINDSIGHT_API_KEY` | Hindsight key. Empty → local demo mode | – |
| `HINDSIGHT_BASE_URL` | Hindsight endpoint. Use the URL shown in your Hindsight Cloud dashboard, or `http://localhost:8888` if self-hosting (key optional on localhost) | `https://api.hindsight.vectorize.io` |
| `HINDSIGHT_BANK_ID` | Memory bank used by this app | `threattrace-demo` |
| `HINDSIGHT_TIMEOUT_SECONDS` | Retain waits for server-side extraction, so keep generous | `120` |

## Run
```powershell
cd ThreatTrace\backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000 . Click **Test Hindsight connection** to confirm real connectivity before presenting.

## Demo workflow
See `docs/DEMO_SCRIPT.md`. In short: analyse sample **#1** → shows *Stored in Hindsight*; analyse sample **#2** (same IP/user) → *Related previous investigations* shows the recalled case #1; submit analyst feedback → analyse #2 again → the recalled list now includes the analyst feedback.

## Testing
```powershell
cd ThreatTrace\backend
pytest -q                                  # automated tests (services are MOCKED)
python ..\scripts\check_integrations.py    # REAL Groq + Hindsight round-trip with your keys
```
`pytest` verifies ThreatTrace's logic and request shapes (21 tests). It does **not** prove the live services work; `check_integrations.py` does, and prints PASS/FAIL/SKIPPED honestly.

## Limitations
- Hindsight Cloud URL/behaviour must be confirmed with your own account; the live service could not be reached while building this version.
- Relationships are shared-indicator matches against recalled text (context, not proof); shared generic values such as a common domain can create weak links.
- Hindsight recall returns facts it extracted from retained text, so recalled wording may differ from what was stored, and relevance depends on Hindsight.
- Investigation records for the feedback form are cached in server memory; after a restart the UI re-sends the alert text so feedback still works.
- No threat-intelligence enrichment: indicators are never looked up, so nothing is "verified".
- Not authenticated and not intended for internet exposure or real production data; use synthetic or authorised telemetry only.
- Reports are triage aids, not verdicts. An analyst must verify them.

## Security notes
`.env` is git-ignored (check `.gitignore`); keys are read only server-side, never sent to the browser, and masked in error messages. Alert/memory text is treated as untrusted in the LLM prompt, and the UI renders all dynamic text with `textContent`.

## Team
Add team member names and contributions here before submission.
