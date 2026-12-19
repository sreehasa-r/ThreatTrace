"""Hindsight memory layer for ThreatTrace.

Real mode ("hindsight") uses the official `hindsight-client` package:
  * retain -> client.aretain(bank_id, content, context=, document_id=, tags=, metadata=, timestamp=)
  * recall -> client.arecall(bank_id, query, budget=, max_tokens=)
which map to  POST /v1/default/banks/{bank_id}/memories  and
              POST /v1/default/banks/{bank_id}/memories/recall  (Bearer auth).

If no Hindsight credentials are configured the app runs in "local-demo" mode.
That mode keeps a session-only list so the UI flow can be exercised, but it is
NOT Hindsight, never reports itself as Hindsight, and is lost on restart.

Failures are never hidden: every call returns a dict containing `mode`, a
success flag, and (on failure) `error_kind` + a sanitized `error` message.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any

HINDSIGHT = "hindsight"
LOCAL_DEMO = "local-demo"
LOCAL_LABEL = "LOCAL DEMO (session only, NOT Hindsight)"


def _is_local_url(url: str) -> bool:
    return bool(re.match(r"https?://(localhost|127\.0\.0\.1|\[::1\])(:|/|$)", url or ""))


class HindsightMemory:
    def __init__(self) -> None:
        self.base = os.getenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io").strip().rstrip("/")
        self.key = os.getenv("HINDSIGHT_API_KEY", "").strip()
        self.bank = os.getenv("HINDSIGHT_BANK_ID", "threattrace-demo").strip() or "threattrace-demo"
        self.timeout = float(os.getenv("HINDSIGHT_TIMEOUT_SECONDS", "120"))
        self._client = None
        self._bank_ready = False
        self._local: list[dict[str, Any]] = []  # local-demo only

    # ------------------------------------------------------------------ mode
    @property
    def configured(self) -> bool:
        """True when real Hindsight credentials/endpoint are available."""
        if not self.base:
            return False
        return bool(self.key) or _is_local_url(self.base)  # self-hosted localhost may run without a key

    @property
    def mode(self) -> str:
        return HINDSIGHT if self.configured else LOCAL_DEMO

    def _get_client(self):
        if self._client is None:
            from hindsight_client import Hindsight

            self._client = Hindsight(base_url=self.base, api_key=self.key or None, timeout=self.timeout)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass

    # ---------------------------------------------------------------- errors
    def _classify(self, exc: Exception) -> tuple[str, str]:
        name = type(exc).__name__
        status = getattr(exc, "status", None)
        text = str(exc)
        if self.key:
            text = text.replace(self.key, "***")
        text = text[:300]
        low = (name + " " + text).lower()
        if status in (401, 403) or "unauthorized" in low or "forbidden" in low:
            return "auth", "Hindsight rejected the API key (401/403). Check HINDSIGHT_API_KEY."
        if status == 404:
            return "not_found", "Hindsight returned 404. Check HINDSIGHT_BASE_URL and HINDSIGHT_BANK_ID."
        if status == 429:
            return "rate_limit", "Hindsight rate limit reached. Wait and retry."
        if "timeout" in low or "timed out" in low:
            return "timeout", "Hindsight request timed out."
        if any(k in low for k in ("connect", "dns", "name or service", "resolve", "unreachable", "refused")):
            return "connection", f"Cannot reach Hindsight at {self.base}."
        return "error", f"Hindsight error ({name}): {text}"

    async def _ensure_bank(self) -> None:
        """Create the bank if missing (idempotent upsert). Failure here is non-fatal:
        retain/recall will surface the real error if the bank is truly unusable."""
        if self._bank_ready:
            return
        try:
            await self._get_client().acreate_bank(
                self.bank,
                name="ThreatTrace investigations",
                mission=(
                    "Defensive SOC investigation memory: past alert investigations, extracted indicators, "
                    "assessments and analyst verdicts/corrections. Analyst feedback outranks earlier model output."
                ),
            )
        except Exception:
            pass
        self._bank_ready = True

    # ---------------------------------------------------------------- recall
    async def recall(self, query: str, terms: list[str] | None = None) -> dict[str, Any]:
        """Recall prior investigation/feedback memories relevant to `query`."""
        if not self.configured:
            return self._local_recall(terms or [])
        try:
            await self._ensure_bank()
            resp = await self._get_client().arecall(self.bank, query, budget="mid", max_tokens=2048)
        except Exception as exc:
            kind, msg = self._classify(exc)
            return {"mode": HINDSIGHT, "ok": False, "memories": [], "error_kind": kind, "error": msg}
        memories = [self._normalize(r) for r in (resp.results or [])]
        return {"mode": HINDSIGHT, "ok": True, "memories": memories}

    @staticmethod
    def _normalize(r: Any) -> dict[str, Any]:
        tags = list(getattr(r, "tags", None) or [])
        meta = dict(getattr(r, "metadata", None) or {})
        doc_id = getattr(r, "document_id", None)
        case_id = meta.get("investigation_id") or next(
            (t.split(":", 1)[1] for t in tags if t.startswith("case:")), None
        )
        text = getattr(r, "text", "") or ""
        if not case_id:  # tags may not survive fact extraction; fall back to the id written in the text
            m = re.search(r"investigation ([0-9a-f]{8}-[0-9a-f-]{27})", text, re.I)
            case_id = m.group(1) if m else None
        low = text.lower()
        if "analyst_feedback" in tags:
            kind = "analyst_feedback"
        elif "investigation" in tags:
            kind = "investigation"
        elif "analyst feedback on threattrace" in low:  # tag-less fallback (strict phrases only)
            kind = "analyst_feedback"
        elif "threattrace investigation" in low:
            kind = "investigation"
        else:
            kind = "memory"
        return {
            "text": getattr(r, "text", "") or "",
            "fact_type": getattr(r, "type", None),
            "context": getattr(r, "context", None),
            "document_id": doc_id,
            "investigation_id": case_id,
            "kind": kind,
            "tags": tags,
            "occurred_at": str(getattr(r, "occurred_start", None) or getattr(r, "mentioned_at", None) or ""),
        }

    # ---------------------------------------------------------------- retain
    async def retain(self, content: str, *, document_id: str, kind: str, case_id: str,
                     context: str, extra_tags: list[str] | None = None) -> dict[str, Any]:
        """Store `content` as a memory. `kind` is 'investigation' or 'analyst_feedback'."""
        tags = [kind, f"case:{case_id}", *(extra_tags or [])]
        meta = {"investigation_id": case_id, "kind": kind, "app": "threattrace"}
        now = datetime.now(timezone.utc)
        if not self.configured:
            self._local.append({"text": content, "document_id": document_id, "investigation_id": case_id,
                                "kind": kind, "tags": tags, "context": context, "occurred_at": now.isoformat()})
            return {"mode": LOCAL_DEMO, "stored": False, "local_session_only": True,
                    "note": LOCAL_LABEL + " - nothing was sent to Hindsight."}
        try:
            await self._ensure_bank()
            resp = await self._get_client().aretain(
                self.bank, content, timestamp=now, context=context,
                document_id=document_id, metadata=meta, tags=tags)
        except Exception as exc:
            kind_, msg = self._classify(exc)
            return {"mode": HINDSIGHT, "stored": False, "error_kind": kind_, "error": msg}
        return {"mode": HINDSIGHT, "stored": bool(getattr(resp, "success", True)),
                "bank_id": self.bank, "document_id": document_id,
                "items_count": getattr(resp, "items_count", None),
                "operation_id": getattr(resp, "operation_id", None)}

    # ----------------------------------------------------------------- check
    async def check(self) -> dict[str, Any]:
        """Live connectivity/auth check (performs one small real recall)."""
        if not self.configured:
            return {"mode": LOCAL_DEMO, "reachable": False,
                    "detail": "Hindsight is not configured (HINDSIGHT_API_KEY empty). " + LOCAL_LABEL}
        r = await self.recall("connectivity check")
        if r["ok"]:
            return {"mode": HINDSIGHT, "reachable": True, "bank_id": self.bank,
                    "detail": f"Connected to {self.base}; bank '{self.bank}' recall succeeded."}
        return {"mode": HINDSIGHT, "reachable": False, "error_kind": r["error_kind"], "detail": r["error"]}

    # ------------------------------------------------------------ local demo
    def _local_recall(self, terms: list[str]) -> dict[str, Any]:
        wanted = {t.lower() for t in terms if t}
        hits = []
        for m in self._local:
            hay = m["text"].lower()
            matched = [t for t in wanted if t in hay]
            if matched:
                hits.append({**m, "fact_type": "local", "matched_terms": matched})
        hits.sort(key=lambda m: len(m["matched_terms"]), reverse=True)
        return {"mode": LOCAL_DEMO, "ok": True, "memories": hits[:8]}
