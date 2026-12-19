"""Live integration check. Run this on YOUR machine with real credentials in backend/.env.

    cd backend
    python ..\\scripts\\check_integrations.py        (Windows)
    python ../scripts/check_integrations.py          (macOS/Linux)

It performs REAL calls and prints PASS / FAIL / SKIPPED for each step. Nothing is faked.
"""
import asyncio
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / "backend" / ".env")

from app import analysis  # noqa: E402
from app.indicators import extract_indicators  # noqa: E402
from app.memory import HindsightMemory  # noqa: E402


async def main() -> int:
    failures = 0

    # ---- Groq
    if not analysis.groq_configured():
        print("[SKIPPED] Groq: GROQ_API_KEY is empty")
    else:
        alert = "Alert: failed logins then success for user test@example.test from 198.51.100.24 to vpn.example.test"
        r = await analysis.analyze(alert, extract_indicators(alert), [])
        if r["analysis_mode"] == "groq":
            print(f"[PASS] Groq: model {r.get('model')} returned a structured report (severity {r['severity']}, confidence {r['confidence']}%)")
        else:
            failures += 1
            print(f"[FAIL] Groq: {r['analysis_note']}")

    # ---- Hindsight
    mem = HindsightMemory()
    if not mem.configured:
        print("[SKIPPED] Hindsight: HINDSIGHT_API_KEY is empty (app would run in local demo mode)")
        return failures
    print(f"Hindsight base={mem.base} bank={mem.bank}")
    chk = await mem.check()
    if not chk["reachable"]:
        print(f"[FAIL] Hindsight connection/auth: {chk['detail']}")
        await mem.aclose()
        return failures + 1
    print("[PASS] Hindsight connection + auth + recall call")

    marker = f"TT-CHECK-{uuid.uuid4().hex[:8]}"
    case = str(uuid.uuid4())
    ret = await mem.retain(
        f"ThreatTrace investigation {case}. Alert text: integration check {marker} source IP 203.0.113.250 "
        f"contacted vpn.check.example.test. Analyst review pending.",
        document_id=f"investigation-{case}", kind="investigation", case_id=case, context="ThreatTrace integration check")
    if ret.get("stored"):
        print(f"[PASS] Hindsight retain: stored document {ret['document_id']}")
    else:
        failures += 1
        print(f"[FAIL] Hindsight retain: {ret.get('error')}")
    rec = await mem.recall(f"Prior investigations related to 203.0.113.250 {marker}")
    if not rec["ok"]:
        failures += 1
        print(f"[FAIL] Hindsight recall: {rec['error']}")
    else:
        hit = [m for m in rec["memories"] if "203.0.113.250" in m["text"] or marker in m["text"]]
        print(f"[{'PASS' if hit else 'WARN'}] Hindsight recall returned {len(rec['memories'])} memories, {len(hit)} matching the test record")
        if not hit:
            print("        (Retain may still be processing, or fact extraction rephrased the text. Wait ~30s and re-run.)")
        for m in rec["memories"][:3]:
            print("        -", m["kind"], "|", m["text"][:110].replace("\n", " "))
    await mem.aclose()
    return failures


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
