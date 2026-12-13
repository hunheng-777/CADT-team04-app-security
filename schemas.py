"""schemas.py - strict Pydantic models. Anything unexpected -> HTTP 400."""
import re
from typing import List, Optional
from uuid import UUID

from pydantic import (BaseModel, ConfigDict, Field, StrictInt, StrictStr,
                      field_validator)

SESSION_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
# letters, digits, space and a few safe punctuation chars only
SAFE_TEXT_RE = re.compile(r"^[A-Za-z0-9 .,_:#@/()-]*$")
MAX_CENTS = 1_000_000_000_00  # 1 billion units, sanity cap


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TransferRequest(StrictModel):
    from_account_id: UUID
    to_account_id: UUID
    amount_cents: StrictInt = Field(gt=0, le=MAX_CENTS)
    reference: StrictStr = Field(default="", max_length=140)

    @field_validator("from_account_id", "to_account_id")
    @classmethod
    def must_be_v4(cls, v):
        if v.version != 4:
            raise ValueError("uuid4 required")
        return v

    @field_validator("reference")
    @classmethod
    def safe_reference(cls, v):
        if not SAFE_TEXT_RE.match(v):
            raise ValueError("bad characters")
        return v


class TransactionQuery(StrictModel):
    q: StrictStr = Field(default="", max_length=64)


class Attachment(StrictModel):
    name: StrictStr = Field(min_length=1, max_length=255)
    content: StrictStr = Field(max_length=20000)


class AiAssistRequest(StrictModel):
    message: StrictStr = Field(min_length=1, max_length=4000)
    session_id: Optional[StrictStr] = Field(default=None, max_length=64)
    attachments: Optional[List[Attachment]] = Field(default=None, max_length=3)

    @field_validator("session_id")
    @classmethod
    def valid_session(cls, v):
        if v is not None and not SESSION_RE.match(v):
            raise ValueError("bad session_id")
        return v    