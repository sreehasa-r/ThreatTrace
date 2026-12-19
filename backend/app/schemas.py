from typing import Literal, Optional

from pydantic import BaseModel, Field


class InvestigateRequest(BaseModel):
    alert: str = Field(min_length=10, max_length=12000)


class FeedbackRequest(BaseModel):
    investigation_id: str = Field(min_length=8, max_length=64)
    verdict: Literal["true_positive", "false_positive", "needs_review"]
    note: str = Field(default="", max_length=2000)
    # Fallbacks used only if the server restarted and no longer holds the investigation.
    alert: Optional[str] = Field(default=None, max_length=12000)
    summary: Optional[str] = Field(default=None, max_length=2000)
