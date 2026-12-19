# Demo script (about 3 minutes)

## Before you present
1. `backend/.env` has `HINDSIGHT_API_KEY`, `HINDSIGHT_BASE_URL`, `GROQ_API_KEY` set.
2. Run `python ..\scripts\check_integrations.py` (from `backend`) and confirm PASS lines.
3. Start the app, open http://127.0.0.1:8000, click **Test Hindsight connection** → green "connected".
4. For a clean demo use a fresh bank: set `HINDSIGHT_BANK_ID=threattrace-demo-<today>` and restart.
5. Header pills should read "Hindsight: configured" and "Groq: <model>". If either says *not configured / fallback / local demo*, do NOT claim live integration.

## Script
**Opening (15s):** "Alerts rarely happen in isolation. ThreatTrace gives an AI triage agent a memory, using Hindsight, so each case benefits from earlier ones — with the analyst always in charge."

**1. First investigation (45s):** Click sample **#1** → **Analyse Alert**. Point out: extracted indicators (marked *unverified*), severity/confidence, evidence vs assumptions. In the memory loop panel: Recall = 0 memories (empty memory), Retain = "Stored in Hindsight bank …". Related section says none found — expected for the first alert.

**2. Related investigation (45s):** Click sample **#2** (same IP and user, new target) → **Analyse Alert**. Show **Threat relationships** (IP and user seen before in case #1) and **Related previous investigations**: case #1 recalled from Hindsight, and "Historical context used" in the report referencing it. Say: "Repeated indicators are context, not proof."

**3. Analyst feedback (30s):** Select **False positive**, note "User was travelling; VPN login confirmed legitimate." → **Submit Feedback**. Show "Feedback retained in Hindsight".

**4. Learning (30s):** Click **Analyse Alert** on sample #2 again. Recalled list now includes **Analyst feedback**, and the report's historical context reflects the analyst's correction. (Recall wording comes from Hindsight's extracted facts; if feedback does not appear immediately, wait a few seconds and rerun.)

**Close (10s):** "Memory improves continuity, and the human analyst keeps the final decision."

## Honesty checklist
- Only say "Hindsight" if the UI shows *Stored in Hindsight* / *Hindsight: N memories recalled*.
- Only say "LLM-generated" if the report has no yellow "FALLBACK DEMO" banner.
- Sample #3 is deliberately unrelated: it should recall nothing relevant.
