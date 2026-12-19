# How ThreatTrace uses Hindsight

Hindsight is ThreatTrace's persistent memory. It is called on every investigation and every piece of analyst feedback.

## The loop
**alert → recall → analyse → retain → analyst feedback → retain feedback → future recall**

1. **Recall (before analysis).** `memory.recall()` calls the Hindsight SDK `arecall(bank_id, query)` (REST: `POST /v1/default/banks/{bank}/memories/recall`). The query is built from the alert's extracted indicators (IPs, domains, emails, hashes…). Results are normalised into "previous investigation" or "analyst feedback" items using the tags/metadata we stored.
2. **Link.** ThreatTrace compares the new alert's indicators with the recalled text and lists shared indicators per recalled case, plus any analyst verdict that case recorded. This is the "threat relationships" view.
3. **Analyse.** The recalled items are passed to the Groq model inside a `<recalled_memories>` block, with instructions to treat them as *context, not proof* and to weigh analyst verdicts above earlier model output. The UI shows exactly which memories were recalled.
4. **Retain (after analysis).** `aretain(bank_id, content, document_id="investigation-<id>", tags=["investigation","case:<id>"], context, metadata, timestamp)` (REST: `POST /v1/default/banks/{bank}/memories`). The content is readable text: alert, indicators (marked unverified), automated assessment, "analyst review pending".
5. **Analyst feedback.** The verdict (true positive / false positive / needs review) and note are retained as a separate memory tagged `analyst_feedback`, `case:<id>`, `verdict:<v>`, stating that the analyst verdict takes precedence.
6. **Learning.** On the next related alert, recall can return both the earlier investigation *and* the analyst's correction, so the new report reflects what the analyst decided.

## Configuration
`HINDSIGHT_BASE_URL`, `HINDSIGHT_API_KEY`, `HINDSIGHT_BANK_ID` (all in `backend/.env`). The app creates the bank on first use (idempotent) with a SOC-oriented mission.

## What is and isn't real
- **Hindsight mode:** real SDK calls over HTTPS with Bearer auth. The UI says "Stored in Hindsight bank …" only when the SDK call succeeded; failures (401/403, 404, 429, timeout, connection) are shown as errors, never as success.
- **Local demo mode** (no API key): session-only list, labelled "NOT Hindsight". Never reports a successful Hindsight store.
- Memory is not ground truth. A familiar IP is not proof of an attack, and a past false positive must not suppress a new alert without current evidence.

## Verification status
Request shapes (routes, Bearer header, payload) were checked by running the official `hindsight-client` against a local stub server, and tests mock the client. A live round-trip with real credentials must be run with `python scripts/check_integrations.py`; capture its output and the UI's "Stored in Hindsight" message for judging.
