"""Prepaid number rental and verified Exotel inbound history."""
import base64
import hmac
import json
from datetime import datetime
import os
import re
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if __package__:
    from . import admin, gmail, telephony
else:
    import admin, gmail, telephony

router = APIRouter()
Auth = Annotated[str | None, Header()]
Price = Annotated[int, Field(strict=True, ge=100, le=99999999)]


class RequestNumber(BaseModel):
    model_config = ConfigDict(extra="forbid")
    monthly_paise: Price


class Operation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["offer", "authorize", "activate", "release"]
    reason: str = Field(min_length=5, max_length=300)
    monthly_paise: Price | None = None
    phone: str | None = Field(default=None, pattern=r"^\+[1-9][0-9]{7,14}$")
    rental_id: UUID | None = None
    provider_term_confirmed: StrictBool = False


class ImportCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sid: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    transcript: str | None = Field(default=None, min_length=1, max_length=16000)
    consent_confirmed: StrictBool = False


def cryptor():
    try:
        key = base64.urlsafe_b64decode(os.environ["VOICE_TRANSCRIPT_KEY"])
        if len(key) != 32:
            raise ValueError("length")
        return AESGCM(key)
    except (KeyError, ValueError):
        raise HTTPException(503, "Transcript storage unavailable") from None


def context(business, sid):
    return f"sagi:inbound:{business}:{sid}".encode()


def present(data, business):
    if data.get("result") != "ok":
        raise HTTPException({"forbidden": 403, "missing": 404, "blocked": 409}.get(data.get("result"), 503),
                            "Number operation unavailable")
    for call in data.get("incoming", []):
        cipher = call.pop("transcript_cipher", None)
        sid = call.pop("provider_sid")
        call["transcript"] = None
        if cipher:
            try:
                binary = base64.urlsafe_b64decode(cipher)
                call["transcript"] = cryptor().decrypt(binary[:12], binary[12:], context(business, sid)).decode()
            except Exception:
                call["transcript_unavailable"] = True
    return gmail.no_cache(data)


async def customer(business, authorization, action, price=None):
    core = gmail.core()
    user = await core.user_id(authorization)
    data = await core.rpc("number_customer", {"p_user": user, "p_business": str(business),
                                              "p_action": action, "p_price": price})
    return present(data, business)


@router.get("/workspaces/{business}/number")
async def number_list(business: UUID, authorization: Auth = None):
    return await customer(business, authorization, "list")


@router.post("/workspaces/{business}/number/request")
async def request_number(business: UUID, body: RequestNumber, authorization: Auth = None):
    return await customer(business, authorization, "request", body.monthly_paise)


@router.post("/workspaces/{business}/number/cancel")
async def cancel(business: UUID, authorization: Auth = None):
    return await customer(business, authorization, "cancel")


async def operator(business, authorization, action, price=None, phone=None, rental=None, reason=None):
    uid = await admin.actor(authorization)
    data = await gmail.core().rpc("number_admin", {
        "p_actor": uid, "p_business": str(business), "p_action": action, "p_price": price,
        "p_phone": phone, "p_rental": str(rental) if rental else None, "p_reason": reason,
    })
    # Customer history is outside the operator fulfilment workflow.
    data.pop("incoming", None)
    return admin.result(data)


@router.get("/admin/api/workspaces/{business}/number")
async def operator_summary(business: UUID, authorization: Auth = None):
    return await operator(business, authorization, "list")


@router.post("/admin/api/workspaces/{business}/number")
async def number_operation(business: UUID, body: Operation, authorization: Auth = None):
    if body.action in ("authorize", "activate", "release") and not body.provider_term_confirmed:
        raise HTTPException(422, "Confirm fixed-term provider terms or completed release")
    return await operator(business, authorization, body.action, body.monthly_paise, body.phone, body.rental_id, body.reason)


@router.post("/admin/api/workspaces/{business}/number/import-call")
async def import_call(business: UUID, body: ImportCall, authorization: Auth = None):
    uid = await admin.actor(authorization)
    core = gmail.core()
    # Verify allowlisting before touching any provider API.
    access = await core.rpc("number_admin", {"p_actor": uid, "p_business": str(business), "p_action": "list",
                            "p_price": None, "p_phone": None, "p_rental": None, "p_reason": None})
    if access.get("result") != "ok":
        raise HTTPException(403, "Operator access required")
    if body.transcript and not body.consent_confirmed:
        raise HTTPException(422, "Recorded caller consent required")
    if os.getenv("ENABLE_EXOTEL_INBOUND_IMPORT") != "true":
        raise HTTPException(503, "Inbound import disabled")
    try:
        cfg = {"account": os.environ["EXOTEL_ACCOUNT_SID"], "key": os.environ["EXOTEL_API_KEY"],
               "token": os.environ["EXOTEL_API_TOKEN"], "host": os.getenv("EXOTEL_VOICE_HOST", "api.in.exotel.com")}
        if not re.fullmatch(r"[A-Za-z0-9_-]+", cfg["account"]):
            raise ValueError()
        receipt = await telephony.details(cfg, body.sid)
        if receipt.get("AccountSid") != cfg["account"] or receipt.get("Direction") != "inbound":
            raise ValueError()
        started = datetime.fromisoformat(receipt["StartTime"])
        if started.tzinfo is None:
            # Exotel account-local timestamps require explicit account timezone.
            started = started.replace(tzinfo=ZoneInfo(os.environ["EXOTEL_ACCOUNT_TIMEZONE"]))
            if started.utcoffset() != started.replace(fold=1).utcoffset():
                raise ValueError()
        phone = receipt.get("PhoneNumber") or receipt.get("PhoneNumberSid")
        caller, outcome = receipt.get("From"), receipt.get("Status")
        # Legacy India CDRs may use trunk-prefixed national numbers.
        if os.getenv("EXOTEL_ACCOUNT_COUNTRY") == "IN":
            if isinstance(phone, str) and re.fullmatch(r"0[1-9][0-9]{9}", phone):
                phone = "+91" + phone[1:]
            if isinstance(caller, str) and re.fullmatch(r"0[1-9][0-9]{9}", caller):
                caller = "+91" + caller[1:]
        if not all(isinstance(v, str) and re.fullmatch(r"\+[1-9][0-9]{7,14}", v) for v in (phone,caller)):
            raise ValueError()
        if outcome not in ("completed", "failed", "busy", "no-answer"):
            raise ValueError()
    except Exception:
        raise HTTPException(409, "Verified terminal inbound call required") from None
    cipher = None
    if body.transcript:
        nonce = os.urandom(12)
        cipher = base64.urlsafe_b64encode(nonce + cryptor().encrypt(nonce, body.transcript.encode(), context(business, body.sid))).decode()
    return admin.result(await core.rpc("number_record_inbound", {
        "p_actor": uid, "p_business": str(business), "p_sid": body.sid, "p_phone": phone,
        "p_caller": caller, "p_started": started.isoformat(), "p_outcome": outcome, "p_cipher": cipher,
    }))


@router.post("/voice/inbound/events")
async def inbound_event(request: Request):
    """Exotel ExoML inbound lifecycle. This endpoint never dials or starts audio."""
    user = os.getenv("EXOTEL_EVENT_USER", "")
    password = os.getenv("EXOTEL_EVENT_PASSWORD", "")
    account = os.getenv("EXOTEL_ACCOUNT_SID", "")
    if not user or not account or len(password) < 32:
        raise HTTPException(503, "Inbound event receiver unavailable")
    expected = b"Basic " + base64.b64encode(f"{user}:{password}".encode())
    if not hmac.compare_digest(expected, request.headers.get("authorization", "").encode()):
        raise HTTPException(401, "Provider authentication required")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 16384:
            raise HTTPException(413, "Event too large")
        raw.extend(chunk)
    try:
        event = json.loads(raw)
        if event["event_sid"] != request.headers.get("x-exotel-event-sid") or not telephony.SAFE_ID.fullmatch(event["event_sid"]):
            raise ValueError()
        data = event["data"]
        if data["account_sid"] != account:
            raise ValueError()
        if event["event_name"] not in ("leg_incoming","leg_terminated"):
            return Response(status_code=204)
        started = datetime.fromisoformat(data["start_time"])
        if started.tzinfo is None or not telephony.SAFE_ID.fullmatch(data["leg_sid"]):
            raise ValueError()
        if not all(re.fullmatch(r"\+[1-9][0-9]{7,14}", data[key]) for key in ("contact_uri","exophone")):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, "Invalid inbound event") from None
    await gmail.core().rpc("number_inbound_event", {
        "p_sid":data["leg_sid"], "p_phone":data["exophone"], "p_caller":data["contact_uri"],
        "p_started":started.isoformat(), "p_event":event["event_name"], "p_state":str(data.get("state",""))[:32],
    })
    return Response(status_code=204)
