"""Automated tests.

IMPORTANT: Hindsight and Groq are MOCKED here (FakeHindsight / monkeypatched _call_groq).
These tests verify ThreatTrace's own logic and the request shapes it sends. They do NOT prove
that the live Hindsight or Groq services work - use scripts/check_integrations.py for that.
"""
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import analysis, main
from app.indicators import extract_indicators
from app.memory import HindsightMemory

ALERT1 = ("Alert: failed logins then success for analyst@example.test.\nSource IP: 198.51.100.24\n"
          "Destination: vpn.example.test\nContext: unusual network.")
ALERT2 = ("Alert: Authentication anomaly for analyst@example.test.\nSource IP: 198.51.100.24\n"
          "Destination: mail.example.test\nContext: new session after VPN login.")


# ----------------------------------------------------------- fakes / fixtures
class FakeHindsight:
    """Mimics the official hindsight-client async surface used by ThreatTrace."""

    def __init__(self, fail_with=None):
        self.items, self.calls, self.fail_with = [], [], fail_with

    async def acreate_bank(self, bank_id, **kw):
        self.calls.append(("create_bank", bank_id))

    async def aretain(self, bank_id, content, **kw):
        self.calls.append(("retain", bank_id, kw))
        if self.fail_with:
            raise self.fail_with
        self.items.append((content, kw))
        return SimpleNamespace(success=True, items_count=1, operation_id=None)

    async def arecall(self, bank_id, query, **kw):
        self.calls.append(("recall", bank_id, query))
        if self.fail_with:
            raise self.fail_with
        results = []
        for content, kw2 in self.items:
            if "198.51.100.24" in query and "198.51.100.24" in content:
                results.append(SimpleNamespace(
                    text=content, type="world", context=kw2.get("context"), document_id=kw2.get("document_id"),
                    tags=kw2.get("tags"), metadata=kw2.get("metadata"), occurred_start=None, mentioned_at="2026-12-17"))
        return SimpleNamespace(results=results)

    async def aclose(self):
        pass


class ApiErr(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status = status


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ("GROQ_API_KEY", "HINDSIGHT_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io")
    monkeypatch.setenv("HINDSIGHT_BANK_ID", "test-bank")
    main.memory = HindsightMemory()
    main.session_records.clear()


def use_fake_hindsight(monkeypatch, fake):
    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-key")
    mem = HindsightMemory()
    mem._client = fake
    main.memory = mem
    return mem


client = TestClient(main.app)


# ----------------------------------------------------------------- indicators
def test_indicator_extraction():
    text = ("Beacon to http://evil.example.test/a.php from 203.0.113.9 and 999.1.1.1; contact a@b.example.test; "
            "hash d41d8cd98f00b204e9800998ecf8427e and "
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855; dropped payload.exe; hxxp://x[.]example[.]test/p")
    ind = extract_indicators(text)
    assert ind["ipv4"] == ["203.0.113.9"]  # 999.1.1.1 rejected
    assert "http://evil.example.test/a.php" in ind["url"]
    assert "http://x.example.test/p" in ind["url"]  # refanged
    assert ind["md5"] == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert len(ind["sha256"][0]) == 64
    assert "payload.exe" not in ind.get("domain", [])
    assert "a@b.example.test" in ind["email"]


def test_no_indicators():
    assert extract_indicators("nothing to see here at all") == {}


# --------------------------------------------------------------- basic routes
def test_health_local_demo():
    d = client.get("/api/health").json()
    assert d["hindsight_configured"] is False and d["memory_mode"] == "local-demo"
    assert d["groq_configured"] is False


def test_index_and_samples():
    assert "ThreatTrace" in client.get("/").text
    assert len(client.get("/api/samples").json()) >= 2


def test_validation_rejects_short_alert():
    assert client.post("/api/investigate", json={"alert": "hi"}).status_code == 422


# ------------------------------------------------------- local demo mode flow
def test_local_demo_is_clearly_not_hindsight():
    d = client.post("/api/investigate", json={"alert": ALERT1}).json()
    m = d["memory"]
    assert m["mode"] == "local-demo" and m["retain"]["stored"] is False
    assert "NOT Hindsight" in m["retain"]["note"]
    assert d["report"]["analysis_mode"] == "fallback-demo"
    assert d["report"]["analyst_review_status"] == "Pending analyst review"
    d2 = client.post("/api/investigate", json={"alert": ALERT2}).json()
    assert d2["memory"]["mode"] == "local-demo" and d2["memory"]["recalled_count"] == 1


# ------------------------------------------------ Hindsight (mocked) behaviour
def test_hindsight_retain_then_recall_then_feedback(monkeypatch):
    fake = FakeHindsight()
    use_fake_hindsight(monkeypatch, fake)

    d1 = client.post("/api/investigate", json={"alert": ALERT1}).json()
    assert d1["memory"]["mode"] == "hindsight"
    assert d1["memory"]["retain"]["stored"] is True
    assert d1["memory"]["recalled_count"] == 0  # empty memory handled
    retain_calls = [c for c in fake.calls if c[0] == "retain"]
    assert retain_calls[0][1] == "test-bank"
    kw = retain_calls[0][2]
    assert kw["document_id"].startswith("investigation-") and "investigation" in kw["tags"]
    assert any(t.startswith("case:") for t in kw["tags"])

    d2 = client.post("/api/investigate", json={"alert": ALERT2}).json()
    mem = d2["memory"]["recalled_memories"]
    assert len(mem) == 1 and mem[0]["kind"] == "investigation"
    assert mem[0]["investigation_id"] == d1["investigation_id"]
    assert "prior investigation" in d2["report"]["historical_context"][0]

    fb = client.post("/api/feedback", json={"investigation_id": d1["investigation_id"],
                                            "verdict": "false_positive", "note": "Analyst was travelling."}).json()
    assert fb["feedback_storage"]["stored"] is True
    content, kw = fake.items[-1]
    assert "FALSE POSITIVE" in content and "travelling" in content
    assert "analyst_feedback" in kw["tags"]

    d3 = client.post("/api/investigate", json={"alert": ALERT2}).json()
    kinds = {m["kind"] for m in d3["memory"]["recalled_memories"]}
    assert "analyst_feedback" in kinds  # feedback is recalled for future investigations


@pytest.mark.parametrize("status,kind", [(401, "auth"), (403, "auth"), (429, "rate_limit"), (404, "not_found")])
def test_hindsight_errors_are_surfaced_not_hidden(monkeypatch, status, kind):
    use_fake_hindsight(monkeypatch, FakeHindsight(fail_with=ApiErr(status)))
    d = client.post("/api/investigate", json={"alert": ALERT1}).json()  # investigation still completes
    assert d["memory"]["recall_ok"] is False and d["memory"]["recall_error_kind"] == kind
    assert d["memory"]["retain"]["stored"] is False and d["memory"]["retain"]["error_kind"] == kind


def test_hindsight_connection_error_classified(monkeypatch):
    use_fake_hindsight(monkeypatch, FakeHindsight(fail_with=ConnectionError("Cannot connect to host")))
    d = client.post("/api/investigate", json={"alert": ALERT1}).json()
    assert d["memory"]["recall_error_kind"] == "connection"


def test_api_key_never_in_error_text(monkeypatch):
    use_fake_hindsight(monkeypatch, FakeHindsight(fail_with=RuntimeError("boom test-key boom")))
    d = client.post("/api/investigate", json={"alert": ALERT1}).json()
    assert "test-key" not in str(d)


def test_status_endpoint(monkeypatch):
    assert client.get("/api/status").json()["reachable"] is False  # local demo
    use_fake_hindsight(monkeypatch, FakeHindsight())
    assert client.get("/api/status").json()["reachable"] is True


def test_feedback_unknown_investigation_404():
    r = client.post("/api/feedback", json={"investigation_id": "does-not-exist", "verdict": "needs_review"})
    assert r.status_code == 404


# ------------------------------------------------------------ Groq (mocked)
def test_groq_report_normalized(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")

    async def fake(alert, indicators, memories):
        return analysis.normalize_report({"summary": "s", "severity": "high", "confidence": "72",
                                          "observed_evidence": ["e"], "recommended_defensive_actions": "reset creds"})
    monkeypatch.setattr(analysis, "_call_groq", fake)
    d = client.post("/api/investigate", json={"alert": ALERT1}).json()["report"]
    assert d["analysis_mode"] == "groq" and d["severity"] == "High" and d["confidence"] == 72
    assert d["recommended_actions"] == ["reset creds"]


def test_groq_failure_falls_back_visibly(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")

    async def boom(*a):
        raise analysis.AnalysisError("rate_limit", "Groq rate limit reached.")
    monkeypatch.setattr(analysis, "_call_groq", boom)
    d = client.post("/api/investigate", json={"alert": ALERT1}).json()["report"]
    assert d["analysis_mode"] == "fallback-groq-error" and "rate limit" in d["analysis_note"].lower()


def test_extract_json_handles_code_fences():
    assert analysis._extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert analysis._extract_json('Here: {"a": 2} done') == {"a": 2}


def test_groq_error_mapping():
    class AuthenticationError(Exception):
        status_code = 401
    assert analysis._map_groq_error(AuthenticationError()).kind == "auth"


# ------------------------------------------------------------ relationships
def test_relationships_shared_indicators_and_verdict(monkeypatch):
    use_fake_hindsight(monkeypatch, FakeHindsight())
    d1 = client.post("/api/investigate", json={"alert": ALERT1}).json()
    client.post("/api/feedback", json={"investigation_id": d1["investigation_id"],
                                       "verdict": "false_positive", "note": "travelling"})
    m = client.post("/api/investigate", json={"alert": ALERT2}).json()["memory"]
    rel = {r["indicator"]: r for r in m["relationships"]}
    assert "198.51.100.24" in rel and "analyst@example.test" in rel
    assert "vpn.example.test" not in rel and "mail.example.test" not in rel  # only genuinely shared values
    verdicts = {h["verdict"] for h in rel["198.51.100.24"]["seen_in"]}
    assert "False Positive" in verdicts
    assert all(x["shared_indicators"] for x in m["recalled_memories"])


def test_unrelated_alert_has_no_relationships(monkeypatch):
    use_fake_hindsight(monkeypatch, FakeHindsight())
    client.post("/api/investigate", json={"alert": ALERT1})
    m = client.post("/api/investigate", json={"alert": "Alert: proxy blocked http://203.0.113.77/update.bin from WS-114"}).json()["memory"]
    assert m["relationships"] == []
