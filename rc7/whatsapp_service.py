"""Authoritative multi-tenant WhatsApp Cloud API verification & dispatch service.

Enforces tenant-scoped credential lookup, exclusive phone_number_id ownership,
customer/lead identity binding, consent/suppression/DNC, Meta 24h customer-service
window vs approved template rules, maintenance mode, financial reservation,
stable idempotency, uncertain-outcome fencing, and non-regressing status tracking.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from typing import Any
from uuid import UUID, uuid5, NAMESPACE_URL

import httpx
from fastapi import HTTPException

if "." in (__package__ or ""):
    from .. import config_center, gmail, usage_guard
    from . import whatsapp as wa_proto
else:
    import config_center, gmail, usage_guard
    from rc7 import whatsapp as wa_proto


def tenant_map_token(business_id: str, phone_number_id: str) -> tuple[str | None, bool]:
    """Check explicit per-tenant env token maps (WHATSAPP_TENANT_TOKENS_JSON, MARKETING_ACCOUNTS_JSON).

    Returns (token, claimed_by_other). Never falls back to platform WHATSAPP_ACCESS_TOKEN.
    """
    bid = str(business_id)
    pid = str(phone_number_id or "").strip()
    if not pid:
        return None, False

    raw_tenants = os.getenv("WHATSAPP_TENANT_TOKENS_JSON", "").strip()
    if raw_tenants and raw_tenants != "{}":
        try:
            tdata = json.loads(raw_tenants)
            if isinstance(tdata, dict):
                entry = tdata.get(bid)
                if isinstance(entry, dict) and str(entry.get("phone_number_id", "")).strip() == pid:
                    tok = str(entry.get("token", "")).strip()
                    if tok:
                        return tok, False
                for other_bid, other_cfg in tdata.items():
                    if other_bid != bid and isinstance(other_cfg, dict):
                        if str(other_cfg.get("phone_number_id", "")).strip() == pid:
                            return None, True
        except ValueError:
            return None, False

    raw_mkt = os.getenv("MARKETING_ACCOUNTS_JSON", "").strip()
    if raw_mkt and raw_mkt != "{}":
        try:
            accounts = json.loads(raw_mkt)
            if isinstance(accounts, dict):
                own = accounts.get(bid)
                if isinstance(own, dict) and str(own.get("whatsapp_phone_id", "")).strip() == pid:
                    tok = str(own.get("whatsapp_token", "")).strip()
                    if tok:
                        return tok, False
                for other_bid, cfg in accounts.items():
                    if other_bid != bid and isinstance(cfg, dict):
                        if str(cfg.get("whatsapp_phone_id", "")).strip() == pid:
                            return None, True
        except ValueError:
            pass

    return None, False


async def _resolve_tenant_auth(m, business_id: str, phone_number_id: str | None) -> tuple[dict[str, Any], str | None]:
    """Resolve tenant WhatsApp number ownership and credential authorization without leaking secrets."""
    bid = str(business_id)
    pid = str(phone_number_id or "").strip()
    if not pid:
        return {
            "authorized_owner": False,
            "claimed_by_other": False,
            "provisioned": False,
            "has_tenant_token": False,
            "has_platform_token": bool(os.getenv("WHATSAPP_ACCESS_TOKEN", "").strip()),
            "token_available": False,
            "binding_check_failed": False,
            "source": "none",
        }, None

    tok, map_claimed = tenant_map_token(bid, pid)
    platform_tok = os.getenv("WHATSAPP_ACCESS_TOKEN", "").strip()
    if map_claimed:
        return {
            "authorized_owner": False,
            "claimed_by_other": True,
            "provisioned": False,
            "has_tenant_token": False,
            "has_platform_token": bool(platform_tok),
            "token_available": False,
            "binding_check_failed": False,
            "source": "claimed_by_other",
        }, None

    try:
        binding = await m.rpc("rc7_whatsapp_check_binding", {"p_business": bid, "p_phone_number_id": pid})
    except Exception:
        return {
            "authorized_owner": False,
            "claimed_by_other": False,
            "provisioned": False,
            "has_tenant_token": bool(tok),
            "has_platform_token": bool(platform_tok),
            "token_available": False,
            "binding_check_failed": True,
            "source": "unavailable",
        }, None

    if not isinstance(binding, dict):
        return {
            "authorized_owner": False,
            "claimed_by_other": False,
            "provisioned": False,
            "has_tenant_token": bool(tok),
            "has_platform_token": bool(platform_tok),
            "token_available": False,
            "binding_check_failed": True,
            "source": "unavailable",
        }, None

    db_claimed = bool(binding.get("claimed_by_other"))
    db_prov = binding.get("provisioned") is True
    if db_claimed:
        return {
            "authorized_owner": False,
            "claimed_by_other": True,
            "provisioned": db_prov,
            "has_tenant_token": False,
            "has_platform_token": bool(platform_tok),
            "token_available": False,
            "binding_check_failed": False,
            "source": "claimed_by_other",
        }, None

    if tok:
        return {
            "authorized_owner": True,
            "claimed_by_other": False,
            "provisioned": db_prov,
            "has_tenant_token": True,
            "has_platform_token": bool(platform_tok),
            "token_available": True,
            "binding_check_failed": False,
            "source": "tenant_map",
        }, tok

    if db_prov and platform_tok:
        return {
            "authorized_owner": True,
            "claimed_by_other": False,
            "provisioned": True,
            "has_tenant_token": False,
            "has_platform_token": True,
            "token_available": True,
            "binding_check_failed": False,
            "source": "admin_provisioned",
        }, platform_tok

    return {
        "authorized_owner": db_prov,
        "claimed_by_other": False,
        "provisioned": db_prov,
        "has_tenant_token": False,
        "has_platform_token": bool(platform_tok),
        "token_available": False,
        "binding_check_failed": False,
        "source": "none",
    }, None


async def authorize_tenant_phone(m, business_id: str, phone_number_id: str | None) -> dict[str, Any]:
    """Return non-secret tenant WhatsApp authorization evidence for readiness and UI inspection."""
    info, _ = await _resolve_tenant_auth(m, business_id, phone_number_id)
    return info


async def provider_token(m, business_id: str, phone_number_id: str) -> str | None:
    """Resolve WhatsApp API token strictly scoped to business_id + phone_number_id.

    Permits per-tenant mapped credentials, or platform WHATSAPP_ACCESS_TOKEN ONLY when
    the workspace has an explicit active administrative provisioning binding in PostgreSQL.
    Never falls back to shared WHATSAPP_ACCESS_TOKEN for unprovisioned customer numbers.
    """
    _, tok = await _resolve_tenant_auth(m, business_id, phone_number_id)
    return tok


def derive_source_uuid(business_id: str, idempotency_key: str) -> str:
    """Deterministic UUIDv5 derived strictly from stable business + idempotency key (never wall clock)."""
    return str(uuid5(NAMESPACE_URL, f"sagi:whatsapp:{business_id}:{idempotency_key}"))


async def verify_connection(m, uid: str, business: str) -> dict[str, Any]:
    """Verify workspace WhatsApp Phone Number ID + WABA association against Meta Graph API."""
    st = await m.rpc("rc7_whatsapp_status", {"p_user": uid, "p_business": business})
    if not isinstance(st, dict) or st.get("result") != "ok":
        raise HTTPException(403, "Owner access required")
    pid = st.get("phone_number_id")
    if not pid:
        raise HTTPException(409, "Save WhatsApp Phone Number ID before verifying")
    expected_rev = st.get("config_revision")
    expected_waba = st.get("waba_id")
    expected_display = st.get("display_number")

    token = await provider_token(m, business, str(pid))
    if not token:
        return await m.rpc("rc7_whatsapp_verify", {
            "p_user": uid, "p_business": business,
            "p_verified": False,
            "p_error": "Tenant-authorized or admin-provisioned WhatsApp binding unavailable",
            "p_expected_revision": expected_rev,
        })
    if not expected_waba or not str(expected_waba).strip():
        return await m.rpc("rc7_whatsapp_verify", {
            "p_user": uid, "p_business": business,
            "p_verified": False,
            "p_error": "WhatsApp Business Account ID (waba_id) is required for verification",
            "p_expected_revision": expected_rev,
        })

    version = os.getenv("WHATSAPP_GRAPH_VERSION", "v21.0").strip() or "v21.0"
    verified = False
    verified_waba = None
    verified_display = None
    err = None
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            r = await client.get(
                f"https://graph.facebook.com/{version}/{pid}",
                params={"fields": "id,display_phone_number,verified_name"},
                headers={"Authorization": f"Bearer {token}"},
            )
            if r.status_code != 200:
                err = f"Meta Graph verification returned {r.status_code}"
            else:
                payload = r.json()
                if str(payload.get("id", "")) != str(pid):
                    err = "Meta phone_number_id mismatch"
                else:
                    disp = payload.get("display_phone_number")
                    if disp and expected_display:
                        norm_api = re.sub(r"[^0-9]", "", str(disp))
                        norm_cfg = re.sub(r"[^0-9]", "", str(expected_display))
                        if norm_api and norm_cfg and norm_api != norm_cfg:
                            err = "Meta display_phone_number does not match configured number"
                if err is None:
                    # Independently prove WABA membership via Graph WABA phone_numbers edge (never copy expected_waba blindly).
                    rw = await client.get(
                        f"https://graph.facebook.com/{version}/{expected_waba}/phone_numbers",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    if rw.status_code != 200:
                        err = f"Meta WABA membership check returned {rw.status_code}"
                    else:
                        w_data = rw.json().get("data")
                        matched = None
                        if isinstance(w_data, list):
                            for item in w_data:
                                if isinstance(item, dict) and str(item.get("id", "")) == str(pid):
                                    matched = item
                                    break
                        if matched is None:
                            err = "Phone number ID does not belong to configured WABA"
                        else:
                            w_disp = matched.get("display_phone_number") or disp
                            if w_disp and expected_display:
                                norm_w = re.sub(r"[^0-9]", "", str(w_disp))
                                norm_c = re.sub(r"[^0-9]", "", str(expected_display))
                                if norm_w and norm_c and norm_w != norm_c:
                                    err = "Meta WABA display_phone_number mismatch"
                            if err is None:
                                verified_waba = str(expected_waba)
                                verified_display = str(w_disp or expected_display or "")
                                verified = True
    except (httpx.HTTPError, ValueError):
        err = "Meta Graph API unreachable"

    res = await m.rpc("rc7_whatsapp_verify", {
        "p_user": uid,
        "p_business": business,
        "p_verified": verified,
        "p_error": err,
        "p_expected_revision": expected_rev,
        "p_verified_waba": verified_waba,
        "p_verified_display": verified_display,
    })
    if isinstance(res, dict) and res.get("result") == "stale_revision":
        raise HTTPException(409, "WhatsApp configuration changed during verification; refresh and retry")
    return res if isinstance(res, dict) else {"result": "error", "status": "reauth_required"}


async def sync_template(
    m,
    *,
    uid: str,
    business: str,
    name: str,
    language: str = "en",
    purpose: str = "service",
) -> dict[str, Any]:
    """Query Meta Graph /{waba_id}/message_templates to verify real template approval status."""
    st = await m.rpc("rc7_whatsapp_status", {"p_user": uid, "p_business": business})
    if not isinstance(st, dict) or st.get("result") != "ok":
        raise HTTPException(403, "Owner access required")
    pid = st.get("phone_number_id")
    waba_id = st.get("verified_waba_id")
    if st.get("status") != "connected" or not pid or not waba_id:
        raise HTTPException(409, "Verify WhatsApp WABA connection before syncing Meta templates")

    token = await provider_token(m, business, str(pid))
    if not token:
        raise HTTPException(503, "Tenant-authorized WhatsApp access token unavailable")

    version = os.getenv("WHATSAPP_GRAPH_VERSION", "v21.0").strip() or "v21.0"
    meta_id = None
    meta_status = "UNVERIFIED"
    approved = False
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            r = await client.get(
                f"https://graph.facebook.com/{version}/{waba_id}/message_templates",
                params={"name": name},
                headers={"Authorization": f"Bearer {token}"},
            )
            if r.status_code != 200:
                raise HTTPException(502, f"Meta template lookup returned {r.status_code}")
            items = r.json().get("data")
            if isinstance(items, list):
                req_lang = language.lower().strip()
                req_base = req_lang.split("_", 1)[0].split("-", 1)[0]
                for item in items:
                    if not isinstance(item, dict) or str(item.get("name", "")) != name:
                        continue
                    item_lang = str(item.get("language", "")).lower().strip()
                    item_base = item_lang.split("_", 1)[0].split("-", 1)[0]
                    if item_lang == req_lang or item_base == req_base:
                        meta_status = str(item.get("status", "")).upper().strip() or "PENDING"
                        meta_id = str(item.get("id", "")).strip() or None
                        cat = str(item.get("category", "")).upper().strip()
                        cat_ok = (purpose == "marketing" and cat in ("", "MARKETING")) or (
                            purpose in ("service", "utility") and cat in ("", "UTILITY", "SERVICE")
                        )
                        approved = meta_status == "APPROVED" and bool(meta_id) and cat_ok
                        break
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, "Meta Graph API template verification unreachable") from None

    res = await m.rpc("rc7_whatsapp_register_template", {
        "p_user": uid,
        "p_business": business,
        "p_name": name,
        "p_language": language,
        "p_purpose": purpose,
        "p_approved": approved,
        "p_meta_id": meta_id,
        "p_approval_source": "meta_graph_verified" if approved else "unverified",
        "p_meta_status": meta_status,
        "p_actor": None,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(422, "Template persistence rejected")
    return res


async def dispatch(
    m,
    *,
    uid: str,
    business: str,
    lead_id: str,
    phone: str,
    purpose: str = "service",
    message: str = "",
    template_name: str | None = None,
    template_language: str = "en",
    idempotency_key: str,
    usage_source_id: str | None = None,
) -> dict[str, Any]:
    """Single authoritative WhatsApp outbound service shared by manual and automated paths."""
    cfg = await config_center.effective_config(strict=True)
    if cfg.get("maintenance_mode") or not cfg.get("config_available", True):
        raise HTTPException(503, "Platform in maintenance or unconfirmed safety config; WhatsApp dispatch paused")

    if purpose not in ("service", "callback", "follow_up"):
        raise HTTPException(422, "Marketing campaigns must use the dedicated Marketing pipeline")

    prep = await m.rpc("rc7_whatsapp_prepare_send", {
        "p_user": uid,
        "p_business": business,
        "p_lead": lead_id,
        "p_phone": phone,
        "p_purpose": purpose,
        "p_template_name": template_name,
        "p_template_lang": template_language,
    })
    if not isinstance(prep, dict) or prep.get("result") != "ok":
        reason = prep.get("result") if isinstance(prep, dict) else "blocked"
        status_code = 403 if reason == "forbidden" else 503 if reason == "maintenance" else 409
        raise HTTPException(status_code, f"WhatsApp send blocked ({reason})")

    pid = str(prep["phone_number_id"])
    norm_phone = str(prep["normalized_phone"])
    last_in_raw = prep.get("last_inbound_at")
    last_in = datetime.fromisoformat(last_in_raw.replace("Z", "+00:00")) if isinstance(last_in_raw, str) else None

    # Enforce Meta 24-hour customer service window vs pre-approved template using rc7.whatsapp.recommend_message.
    gate = wa_proto.Eligibility(
        connected=True,
        consent=True,
        suppression_clear=True,
        tenant_verified=True,
        history_complete=True,
        billing_ready=True,
        owner_enabled=True,
        customer_reply_at=last_in,
        approved_template=bool(prep.get("template_approved")),
        template_purpose_matches=bool(template_name and prep.get("template_approved")),
    )
    rec = wa_proto.recommend_message(gate, datetime.now(timezone.utc), purpose="service")
    if rec.mode == "blocked":
        raise HTTPException(409, f"WhatsApp blocked ({rec.reason}): customer outside 24h inbound service window; approved template required")

    token = await provider_token(m, business, pid)
    if not token:
        raise HTTPException(503, "Tenant-authorized WhatsApp provider credential unavailable")

    src_id = usage_source_id or derive_source_uuid(business, idempotency_key)
    await usage_guard.reserve(business, "whatsapp", src_id)

    version = os.getenv("WHATSAPP_GRAPH_VERSION", "v21.0").strip() or "v21.0"
    digits = re.sub(r"[^0-9]", "", norm_phone)
    if rec.mode == "review_template" and template_name:
        graph_payload: dict[str, Any] = {
            "messaging_product": "whatsapp",
            "to": digits,
            "type": "template",
            "template": {
                "name": template_name,
                "language": {"code": template_language or "en"},
            },
        }
        if message.strip():
            graph_payload["template"]["components"] = [
                {"type": "body", "parameters": [{"type": "text", "text": message[:1000]}]}
            ]
        stored_body = message.strip() or f"[Template: {template_name}]"
    else:
        if not message.strip():
            await m.rpc("rc7_release_unused_reservation", {
                "p_business": business, "p_kind": "whatsapp", "p_source": src_id, "p_reason": "empty_body"
            })
            raise HTTPException(422, "Message body is required within 24h customer service window")
        graph_payload = {
            "messaging_product": "whatsapp",
            "to": digits,
            "type": "text",
            "text": {"body": message},
        }
        stored_body = message

    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
            r = await client.post(
                f"https://graph.facebook.com/{version}/{pid}/messages",
                headers={"Authorization": f"Bearer {token}"},
                json=graph_payload,
            )
            r.raise_for_status()
            mid = str(r.json()["messages"][0]["id"])
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if 400 <= code < 500 and code not in (408, 429):
            await m.rpc("rc7_release_unused_reservation", {
                "p_business": business, "p_kind": "whatsapp", "p_source": src_id, "p_reason": f"http_{code}_rejected"
            })
            return {"outcome": "failed", "provider_message_id": None, "error": f"whatsapp_http_{code}", "usage_source_id": src_id}
        return {"outcome": "uncertain", "provider_message_id": None, "error": f"whatsapp_http_{code}", "usage_source_id": src_id}
    except (httpx.TimeoutException, httpx.TransportError, ValueError, KeyError, IndexError):
        return {"outcome": "uncertain", "provider_message_id": None, "error": "whatsapp_transport_uncertain", "usage_source_id": src_id}

    rec_res = await m.rpc("rc7_whatsapp_record_outbound", {
        "p_business": business,
        "p_lead": lead_id,
        "p_phone": norm_phone,
        "p_mid": mid,
        "p_body": stored_body,
        "p_source": src_id,
    })
    return {"outcome": "submitted", "provider_message_id": mid, "record": rec_res, "usage_source_id": src_id, "mode": rec.mode}
