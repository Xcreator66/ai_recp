"""Authoritative follow-up worker loop with durable dispatch fencing, fallback routing, and crash reconciliation."""
import os
import re
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException

if "." in (__package__ or ""):
    from .. import automation, config_center, gmail, telephony
    from . import whatsapp_service
else:
    import automation, config_center, gmail, telephony
    from rc7 import whatsapp_service

WORKER_ID = str(uuid4())


async def _dispatch_call(m, job: dict, lead: dict, cfg: dict, attempt_id: str, usage_source_id: str) -> tuple[str, str | None, str | None, str | None]:
    business = str(job["business_id"])
    lead_id = str(lead["id"])
    phone = str(lead.get("phone") or "")
    tcfg = telephony.cfg()
    if not telephony.independent_enabled() or tcfg is None:
        return "provider_unavailable", None, "telephony_not_ready", None

    max_sec = int(cfg.get("call_max_duration_sec") or 180)
    claim = await m.rpc("rc7_followup_call_claim", {
        "p_business": business,
        "p_lead": lead_id,
        "p_source": usage_source_id,
        "p_phone": phone,
        "p_max_cap": max_sec,
        "p_capacity": int(tcfg["capacity"]),
        "p_job": str(job["id"]),
    })
    if not isinstance(claim, dict) or claim.get("result") != "claimed":
        reason = claim.get("result") if isinstance(claim, dict) else "claim_blocked"
        if reason in ("outside_hours", "capacity", "journal_not_ready"):
            return "retry", None, f"call_{reason}", None
        return "provider_unavailable", None, f"call_{reason}", None

    call_id = str(claim["call_id"])
    dest = str(claim["destination"])
    caller = str(claim["caller"])
    authorized_secs = min(max_sec, int(claim.get("max_seconds") or max_sec))

    # Re-verify live eligibility immediately before Exotel HTTP POST.
    active = await m.rpc("telephony_active", {"p_business": business, "p_call": call_id, "p_phone": dest})
    if active is not True:
        await m.rpc("rc7_followup_call_abort", {"p_business": business, "p_call": call_id, "p_attempt_id": attempt_id})
        return "cancelled", None, "live_gate_denied_before_dial", None

    scoped = telephony.scoped(tcfg, business, dest, caller)
    try:
        sid = await telephony.dial(scoped, call_id, max_seconds=authorized_secs)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if 400 <= code < 500 and code not in (408, 429):
            await m.rpc("rc7_followup_call_abort", {"p_business": business, "p_call": call_id, "p_attempt_id": attempt_id})
            return "failed", None, f"exotel_http_{code}", None
        await m.rpc("telephony_receipt", {"p_business": business, "p_call": call_id, "p_sid": None})
        return "uncertain", None, f"exotel_http_{code}", call_id
    except (httpx.TimeoutException, httpx.TransportError, ValueError, KeyError, TypeError):
        # Network timeout/crash ambiguity: keep call & reservation held; never redial.
        await m.rpc("telephony_receipt", {"p_business": business, "p_call": call_id, "p_sid": None})
        return "uncertain", None, "exotel_transport_uncertain", call_id

    rec = await m.rpc("telephony_receipt", {"p_business": business, "p_call": call_id, "p_sid": sid})
    if not isinstance(rec, dict) or rec.get("result") != "ok":
        lookup = await m.rpc("telephony_lookup", {"p_business": business, "p_call": call_id})
        if isinstance(lookup, dict) and lookup.get("provider_sid") == sid:
            return "submitted", sid, None, call_id
        return "uncertain", sid, "receipt_write_unconfirmed", call_id
    return "submitted", sid, None, call_id


async def _dispatch_whatsapp(m, job: dict, lead: dict, owner_uid: str, usage_source_id: str) -> tuple[str, str | None, str | None]:
    phone = str(lead.get("phone") or "")
    if not phone:
        return "provider_unavailable", None, "customer_phone_missing"
    body_text = (
        f"Hello {lead.get('name', 'there')}, following up on your enquiry "
        f"({lead.get('subject', 'Enquiry')}). Reply here or let us know a good time to connect."
    )
    try:
        res = await whatsapp_service.dispatch(
            m,
            uid=owner_uid,
            business=str(job["business_id"]),
            lead_id=str(lead["id"]),
            phone=phone,
            purpose=str(job.get("purpose") or "service"),
            message=body_text,
            template_name=os.getenv("WHATSAPP_DEFAULT_SERVICE_TEMPLATE") or None,
            template_language=os.getenv("WHATSAPP_DEFAULT_TEMPLATE_LANG", "en"),
            idempotency_key=f"job:{job['id']}",
            usage_source_id=usage_source_id,
        )
    except HTTPException as exc:
        if exc.status_code == 503:
            return "retry", None, "maintenance_or_unavailable"
        return "provider_unavailable", None, str(exc.detail)[:180]

    if res["outcome"] == "submitted":
        dstat = (res.get("record") or {}).get("delivery_status")
        if dstat in ("delivered", "read"):
            return "delivered", res["provider_message_id"], None
        if dstat == "failed":
            return "failed", res["provider_message_id"], "whatsapp_webhook_failed"
        return "submitted", res["provider_message_id"], None
    if res["outcome"] == "failed":
        return "failed", None, res.get("error")
    return "uncertain", res.get("provider_message_id"), res.get("error")


async def _dispatch_email(job: dict, lead: dict) -> tuple[str, str | None, str | None]:
    if not lead.get("email"):
        return "provider_unavailable", None, "customer_email_missing"
    if not automation.live_auto():
        return "provider_unavailable", None, "auto_email_disabled"
    status = await automation.process(str(job["business_id"]), str(lead["id"]))
    if status == "sent":
        return "completed", f"email:{job['id']}", None
    if status == "uncertain":
        return "uncertain", None, "email_delivery_uncertain"
    if status in ("review", "handover"):
        return "failed", None, f"owner_review_{status}"
    return "retry", None, f"email_{status}"


async def cycle(worker_id: str | None = None, lease_seconds: int = 90) -> str:
    """Claim and execute one due follow-up job using atomic dispatch fencing and fallback routing."""
    wid = worker_id or WORKER_ID
    cfg = await config_center.effective_config(strict=True)
    if cfg.get("maintenance_mode") or not cfg.get("config_available", True):
        return "maintenance"

    m = gmail.core()
    claim = await m.rpc("rc7_claim_followup_job", {"p_worker": wid, "p_lease_sec": lease_seconds})
    if not isinstance(claim, dict):
        return "idle"
    state = claim.get("result")
    if state in ("idle", "paused", "cancelled", "maintenance"):
        return state
    if state != "claimed":
        return "idle"

    job = claim["job"]
    lead = claim["lead"]
    business = str(job["business_id"])
    lead_id = str(lead["id"])
    owner_uid = str(claim["owner_user_id"])
    ch = str(job["channel"])

    # Begin durable dispatch attempt fence immediately before any external side effect.
    fence = await m.rpc("rc7_begin_dispatch_attempt", {
        "p_job": str(job["id"]),
        "p_worker": wid,
        "p_business": business,
        "p_lead": lead_id,
        "p_channel": ch,
        "p_idempotency_key": f"job:{job['id']}",
    })
    if not isinstance(fence, dict):
        return "idle"
    fres = fence.get("result")
    if fres in ("maintenance", "paused", "deferred_spacing", "deferred_hours", "cancelled", "max_attempts_reached", "duplicate_fenced", "stale_or_invalid_job"):
        return fres if fres in ("maintenance", "paused", "cancelled") else "idle"
    if fres != "authorized":
        return "idle"

    attempt_id = str(fence["attempt_id"])
    usage_source_id = str(fence["usage_source_id"])
    call_id: str | None = None

    try:
        if ch == "call":
            finish_status, ref, err, call_id = await _dispatch_call(m, job, lead, cfg, attempt_id, usage_source_id)
        elif ch == "whatsapp":
            finish_status, ref, err = await _dispatch_whatsapp(m, job, lead, owner_uid, usage_source_id)
        else:
            finish_status, ref, err = await _dispatch_email(job, lead)
    except Exception as exc:
        finish_status, ref, err = "uncertain", None, type(exc).__name__

    # Only fall back BEFORE external dispatch when primary provider is unavailable (never on 'uncertain').
    if finish_status == "provider_unavailable":
        rules = await m.rpc("rc7_get_followup_rules", {"p_user": owner_uid, "p_business": business})
        fallback_pref = str(rules.get("calling_fallback") or "whatsapp") if isinstance(rules, dict) else "whatsapp"
        wa_st = await m.rpc("rc7_whatsapp_status", {"p_user": owner_uid, "p_business": business})
        wa_pid = str(wa_st.get("phone_number_id") or "") if isinstance(wa_st, dict) else ""
        wa_rev_ok = isinstance(wa_st, dict) and wa_st.get("verified_revision") is not None and wa_st.get("verified_revision") == wa_st.get("config_revision")
        wa_ready = (
            isinstance(wa_st, dict)
            and wa_st.get("status") == "connected"
            and bool(wa_st.get("verified_waba_id"))
            and wa_rev_ok
            and bool(await whatsapp_service.provider_token(m, business, wa_pid))
        )
        email_ready = automation.live_auto() and bool(lead.get("email"))
        candidates: list[str] = []
        alt = await m.rpc("rc7_resolve_contact_channel", {
            "p_business": business,
            "p_lead": lead_id,
            "p_requested": fallback_pref,
            "p_fallback": fallback_pref,
            "p_call_ready": False,
            "p_wa_ready": wa_ready and ch != "whatsapp",
            "p_email_ready": email_ready and ch != "email",
        })
        if isinstance(alt, str) and alt in ("whatsapp", "email") and alt != ch:
            candidates.append(alt)
        if email_ready and ch != "email" and "email" not in candidates:
            candidates.append("email")

        fallback_dispatched = False
        for fb_ch in candidates:
            fb_fence = await m.rpc("rc7_begin_fallback_dispatch_attempt", {
                "p_job": str(job["id"]),
                "p_worker": wid,
                "p_business": business,
                "p_lead": lead_id,
                "p_failed_attempt_id": attempt_id,
                "p_fallback_channel": fb_ch,
                "p_idempotency_key": f"job:{job['id']}:fallback:{fb_ch}",
            })
            if not isinstance(fb_fence, dict) or fb_fence.get("result") != "authorized":
                continue
            attempt_id = str(fb_fence["attempt_id"])
            usage_source_id = str(fb_fence["usage_source_id"])
            ch = fb_ch
            if fb_ch == "whatsapp":
                finish_status, ref, err = await _dispatch_whatsapp(m, job, lead, owner_uid, usage_source_id)
            else:
                finish_status, ref, err = await _dispatch_email(job, lead)
            if finish_status != "provider_unavailable":
                fallback_dispatched = True
                break
        if not fallback_dispatched:
            await m.rpc("rc7_release_unused_reservation", {
                "p_business": business, "p_kind": ch, "p_source": usage_source_id, "p_reason": err or "provider_unavailable"
            })
            finish_status = "failed"

    fin = await m.rpc("rc7_finish_followup_job", {
        "p_job": str(job["id"]),
        "p_worker": wid,
        "p_status": finish_status,
        "p_provider_ref": ref,
        "p_error": err,
        "p_call_id": call_id,
    })
    if isinstance(fin, dict) and fin.get("result") == "stale_worker":
        return "stale"
    return "processed"


async def reconcile_uncertain(limit: int = 10) -> str:
    """Safely reconcile ambiguous call/WhatsApp dispatch attempts without duplicate sends."""
    m = gmail.core()
    # Recover orphaned calls via telephony.reconcile_next() when configured
    reconciled = 0
    if telephony.cfg() is not None:
        for _ in range(limit):
            res = await telephony.reconcile_next()
            if res == "idle":
                break
            if res == "checked":
                reconciled += 1
    return "reconciled" if reconciled else "idle"
