"""Bounded scheduled execution endpoint triggered by Supabase Cron (pg_cron + pg_net).

Preserves Candidate v5 execution integrity, Migration 53/54 fencing, financial reservations,
and call-first safety without requiring a paid continuous background worker.
"""
import asyncio
import hmac
import logging
import os
import time
from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

if __package__:
    from . import automation, billing, call_results, config_center, email_recovery, gmail, marketing, notifications, telephony
    from .rc7 import followup_worker, independent_calls
else:
    import automation, billing, call_results, config_center, email_recovery, gmail, marketing, notifications, telephony
    from rc7 import followup_worker, independent_calls

router = APIRouter()
log = logging.getLogger("sagi.cron")
NO_CACHE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
_TICK_LOCK = asyncio.Lock()

MAX_FOLLOWUP_PASSES = 3
MAX_EMAIL_PASSES = 2
MAX_EMAIL_MONITOR_PASSES = 2
MAX_MARKETING_PASSES = 5
MAX_RECEIPT_PASSES = 5
MAX_BILLING_PASSES = 2


def scheduled_enabled() -> bool:
    return os.getenv("ENABLE_SCHEDULED_EXECUTION", "").strip().lower() == "true"


def cron_secret() -> str:
    return os.getenv("SAGI_CRON_SECRET", "").strip()


def secret_configured() -> bool:
    return len(cron_secret()) >= 43


def render_free_hosting() -> bool:
    return os.getenv("RENDER_FREE_TIER", "true").strip().lower() != "false"


def mailbox_sync_interval_sec() -> int:
    try:
        raw = int(os.getenv("MAILBOX_SYNC_INTERVAL_SEC", "180").strip() or "180")
    except ValueError:
        return 180
    return max(60, min(900, raw))


def http_timeout_ms() -> int:
    try:
        raw = int(os.getenv("CRON_HTTP_TIMEOUT_MS", "65000").strip() or "65000")
    except ValueError:
        return 65000
    return max(10000, min(120000, raw))


def max_wall_seconds() -> float:
    try:
        raw = float(os.getenv("CRON_TICK_MAX_SECONDS", "15").strip() or "15")
    except ValueError:
        return 15.0
    return max(5.0, min(25.0, raw))


def voice_runtime_status() -> dict[str, Any]:
    live_flag = os.getenv("ENABLE_LIVE_VOICE", "").strip().lower() == "true"
    posix_ok = os.name == "posix"
    spool_configured = bool(os.getenv("VOICE_RESULT_SPOOL_DIR", "").strip())
    adapter_ok = telephony.cfg() is not None
    ind_ok = telephony.independent_enabled()
    spool_ready = bool(live_flag and posix_ok and spool_configured and call_results.ready())
    return {
        "live_voice_flag": live_flag,
        "posix_platform": posix_ok,
        "spool_configured": spool_configured,
        "spool_ready": spool_ready,
        "adapter_configured": adapter_ok,
        "independent_enabled": ind_ok,
        "ready": bool(live_flag and posix_ok and spool_ready and adapter_ok),
    }


def declared_capabilities() -> dict[str, bool]:
    v = voice_runtime_status()
    return {
        "email_auto": automation.live_auto(),
        "email_monitor": os.getenv("ENABLE_EMAIL_MONITOR", "").strip().lower() == "true",
        "marketing": marketing.dispatch_enabled(),
        "push": notifications.push_enabled(),
        "voice": v["ready"],
        "exotel_reconcile": telephony.cfg() is not None,
        "billing_reconcile": billing.payment_enabled(),
    }


async def sync_scheduler_config(rpc=None) -> dict[str, Any] | None:
    call_rpc = rpc or gmail.core().rpc
    try:
        return await call_rpc(
            "rc7_cron_sync_config",
            {
                "p_email_interval_sec": mailbox_sync_interval_sec(),
                "p_http_timeout_ms": http_timeout_ms(),
                "p_capabilities": declared_capabilities(),
            },
        )
    except Exception:
        return None


def _authorize(x_sagi_cron_secret: str | None, authorization: str | None) -> None:
    if not scheduled_enabled():
        raise HTTPException(404, "Scheduled execution disabled", headers=NO_CACHE)
    expected = cron_secret()
    if len(expected) < 43:
        raise HTTPException(503, "Scheduler secret not configured", headers=NO_CACHE)
    supplied = (x_sagi_cron_secret or "").strip()
    if not supplied and authorization and authorization.startswith("Bearer "):
        supplied = authorization.split(" ", 1)[1].strip()
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(401, "Unauthorized scheduler request", headers=NO_CACHE)


class CronTickRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    source: str = "pg_cron"
    due_count: int | None = None
    workloads: dict[str, Any] | None = None


async def _run_bounded(
    name: str,
    fn,
    *,
    max_runs: int,
    deadline: float,
    op_timeout_sec: float = 8.0,
    external_side_effect: bool = True,
    stop_results: tuple[str, ...] = ("idle", "disabled", "maintenance", "paused", "not_configured", "credentials_unavailable", "provider_pilot", "sync_deferred"),
    count_results: tuple[str, ...] = ("processed", "checked", "reconciled", "dialing"),
) -> dict[str, Any]:
    started = time.monotonic()
    runs = 0
    processed = 0
    last_res = "idle"
    err = None
    status = "idle"

    try:
        for _ in range(max_runs):
            remaining = deadline - time.monotonic()
            if remaining <= 0.25:
                status = "partial"
                break
            runs += 1
            op_timeout = max(0.5, min(remaining, op_timeout_sec))
            res = await asyncio.wait_for(fn(), timeout=op_timeout)
            last_res = str(res)
            if last_res in count_results:
                processed += 1
            if last_res in ("disabled", "not_configured"):
                status = "disabled"
                break
            if last_res in ("maintenance", "paused"):
                status = last_res
                break
            if last_res in stop_results:
                status = "ok" if processed > 0 else "idle"
                break
        else:
            status = "ok" if processed > 0 else ("deferred" if last_res in ("provider_pilot", "sync_deferred", "uncertain", "pending_verification", "blocked") else "idle")
    except (TimeoutError, asyncio.TimeoutError):
        # Interrupted provider operations must NEVER be retried blindly; keep durable fence/lease uncertain.
        status = "timeout_uncertain" if external_side_effect else "partial"
        err = "operation_timeout"
        log.warning("SAGI_CRON workload=%s timed out cleanly status=%s", name, status)
    except HTTPException as exc:
        status = "error"
        err = f"http_{exc.status_code}"
        log.warning("SAGI_CRON workload=%s failed status=%s", name, exc.status_code)
    except OSError as exc:
        status = "error"
        err = "network_or_port_blocked" if render_free_hosting() else type(exc).__name__
        log.warning("SAGI_CRON workload=%s failed err=%s", name, type(exc).__name__)
    except Exception as exc:
        status = "error"
        err = type(exc).__name__
        log.warning("SAGI_CRON workload=%s failed err=%s", name, err)

    return {
        "status": status,
        "runs": runs,
        "processed": processed,
        "last_result": last_res,
        "duration_ms": int(max(0.0, (time.monotonic() - started) * 1000)),
        "error": err,
    }


@router.post("/internal/cron/tick")
async def scheduled_tick(
    body: CronTickRequest | None = None,
    x_sagi_cron_secret: Annotated[str | None, Header(alias="X-SAGI-Cron-Secret")] = None,
    authorization: Annotated[str | None, Header()] = None,
):
    _authorize(x_sagi_cron_secret, authorization)

    if _TICK_LOCK.locked():
        return JSONResponse({"result": "already_running", "reason": "in_process_lock"}, headers=NO_CACHE)

    async with _TICK_LOCK:
        t0 = time.monotonic()
        run_id = str(uuid4())
        m = gmail.core()

        cfg = await config_center.effective_config(strict=True)
        if cfg.get("maintenance_mode") or not cfg.get("config_available", True):
            return JSONResponse({"result": "maintenance", "run_id": run_id, "executed": False}, headers=NO_CACHE)

        claim = await m.rpc(
            "rc7_cron_claim_execution",
            {"p_run_id": run_id, "p_lease_sec": 90, "p_mode": "scheduled"},
        )
        if not isinstance(claim, dict) or claim.get("result") != "claimed":
            reason = claim.get("result") if isinstance(claim, dict) else "claim_unavailable"
            return JSONResponse({"result": reason, "run_id": run_id, "executed": False}, headers=NO_CACHE)

        workloads: dict[str, dict[str, Any]] = {}
        overall_status = "idle"
        overall_error: str | None = None

        try:
            deadline = t0 + max_wall_seconds()

            # Persist Render MAILBOX_SYNC_INTERVAL_SEC, HTTP timeout & enabled capabilities to DB cleanly.
            await sync_scheduler_config(m.rpc)

            try:
                due_info = await asyncio.wait_for(
                    m.rpc("rc7_cron_discover_and_due", {"p_email_interval_sec": mailbox_sync_interval_sec()}),
                    timeout=min(5.0, max(1.0, deadline - time.monotonic())),
                )
            except Exception as exc:
                due_info = {"result": "unavailable", "error": type(exc).__name__}

            if isinstance(due_info, dict) and due_info.get("result") in ("disabled", "paused", "maintenance"):
                overall_status = due_info["result"]
                return JSONResponse({"result": overall_status, "run_id": run_id, "executed": False}, headers=NO_CACHE)

            # 1. Safe SQL recovery
            async def _run_recovery():
                stale_n = await m.rpc("recover_stale_email", {})
                phone_rec = await m.rpc("rc7_phone_recover", {})
                changed = (isinstance(stale_n, int) and stale_n > 0) or phone_rec == "uncertain"
                return "processed" if changed else "idle"

            workloads["recovery"] = await _run_bounded(
                "recovery", _run_recovery, max_runs=1, deadline=deadline, op_timeout_sec=5.0, external_side_effect=False
            )

            # 2. Follow-ups (authoritative RC7 orchestrator)
            workloads["followups"] = await _run_bounded(
                "followups",
                lambda: followup_worker.cycle(worker_id=run_id, lease_seconds=90),
                max_runs=MAX_FOLLOWUP_PASSES,
                deadline=deadline,
                op_timeout_sec=8.0,
                external_side_effect=True,
            )

            # 3. Uncertain dispatch & provider receipt reconciliation
            workloads["followup_reconcile"] = await _run_bounded(
                "followup_reconcile",
                lambda: followup_worker.reconcile_uncertain(limit=5),
                max_runs=1,
                deadline=deadline,
                op_timeout_sec=6.0,
                external_side_effect=False,
            )
            workloads["receipts"] = await _run_bounded(
                "receipts",
                telephony.reconcile_next,
                max_runs=MAX_RECEIPT_PASSES,
                deadline=deadline,
                op_timeout_sec=5.0,
                external_side_effect=False,
            )

            # 4. Email synchronization & automation (HTTPS Gmail/Graph; Render Free blocks SMTP ports 25/465/587)
            if not automation.live_auto():
                workloads["email"] = {"status": "disabled", "runs": 0, "processed": 0, "last_result": "disabled", "duration_ms": 0, "error": None}
            else:
                workloads["email"] = await _run_bounded(
                    "email",
                    automation.cycle,
                    max_runs=MAX_EMAIL_PASSES,
                    deadline=deadline,
                    op_timeout_sec=8.0,
                    external_side_effect=True,
                )

            # 5. Mailbox OAuth/health monitoring
            if os.getenv("ENABLE_EMAIL_MONITOR", "").lower() != "true":
                workloads["email_monitor"] = {"status": "disabled", "runs": 0, "processed": 0, "last_result": "disabled", "duration_ms": 0, "error": None}
            else:
                workloads["email_monitor"] = await _run_bounded(
                    "email_monitor",
                    email_recovery.cycle,
                    max_runs=MAX_EMAIL_MONITOR_PASSES,
                    deadline=deadline,
                    op_timeout_sec=6.0,
                    external_side_effect=False,
                )

            # 6. Approved RC7 marketing dispatch (HTTPS Resend + Meta Graph)
            if not marketing.dispatch_enabled():
                workloads["marketing"] = {"status": "disabled", "runs": 0, "processed": 0, "last_result": "disabled", "duration_ms": 0, "error": None}
            else:
                workloads["marketing"] = await _run_bounded(
                    "marketing",
                    marketing.cycle,
                    max_runs=MAX_MARKETING_PASSES,
                    deadline=deadline,
                    op_timeout_sec=6.0,
                    external_side_effect=True,
                )

            # 7. Billing reconciliation (and drafts if ENABLE_BILLING_DRAFTS=true)
            workloads["billing"] = await _run_bounded(
                "billing",
                billing.cycle,
                max_runs=MAX_BILLING_PASSES,
                deadline=deadline,
                op_timeout_sec=6.0,
                external_side_effect=False,
                count_results=("paid", "failed"),
                stop_results=("idle", "disabled", "pending_verification"),
            )

            # 8. Real-time voice dispatch: strictly gated on full POSIX + Exotel/Sarvam runtime readiness
            vstatus = voice_runtime_status()
            if not vstatus["ready"]:
                workloads["voice"] = {
                    "status": "disabled",
                    "runs": 0,
                    "processed": 0,
                    "last_result": "voice_runtime_disabled",
                    "duration_ms": 0,
                    "error": None,
                }
            else:
                if vstatus["independent_enabled"]:
                    workloads["voice_independent"] = await _run_bounded(
                        "voice_independent",
                        independent_calls.cycle,
                        max_runs=1,
                        deadline=deadline,
                        op_timeout_sec=6.0,
                        external_side_effect=True,
                    )
                workloads["voice"] = await _run_bounded(
                    "voice",
                    telephony.cycle,
                    max_runs=1,
                    deadline=deadline,
                    op_timeout_sec=6.0,
                    external_side_effect=True,
                )

            # 9. Notifications (daily summaries, integration health events, and push delivery)
            email_ok = workloads["email"]["status"] in ("ok", "idle", "disabled")
            voice_ok = bool(vstatus["ready"] and workloads["voice"]["status"] in ("ok", "idle"))
            workloads["notifications"] = await _run_bounded(
                "notifications",
                lambda: notifications.cycle(email_ok=email_ok, voice_ok=voice_ok),
                max_runs=1,
                deadline=deadline,
                op_timeout_sec=6.0,
                external_side_effect=False,
            )

            statuses = {w["status"] for w in workloads.values()}
            total_processed = sum(int(w.get("processed") or 0) for w in workloads.values())
            if "timeout_uncertain" in statuses:
                overall_status = "timeout_uncertain"
                overall_error = next((w["error"] for w in workloads.values() if w.get("status") == "timeout_uncertain"), "operation_timeout")
            elif "error" in statuses and total_processed == 0 and not (statuses - {"error", "disabled", "idle"}):
                overall_status = "error"
                overall_error = next((w["error"] for w in workloads.values() if w.get("error")), "workload_error")
            elif "partial" in statuses or ("error" in statuses and total_processed > 0):
                overall_status = "partial"
                overall_error = next((w["error"] for w in workloads.values() if w.get("error")), "time_budget_exceeded")
            elif total_processed > 0:
                overall_status = "processed"
            else:
                overall_status = "idle"

            return JSONResponse(
                {
                    "result": overall_status,
                    "run_id": run_id,
                    "executed": True,
                    "duration_ms": int(max(0.0, (time.monotonic() - t0) * 1000)),
                    "workloads": workloads,
                },
                headers=NO_CACHE,
            )
        except Exception as exc:
            overall_status = "error"
            overall_error = type(exc).__name__
            log.warning("SAGI_CRON tick aborted err=%s", overall_error)
            raise HTTPException(500, "Scheduled tick execution failed", headers=NO_CACHE) from None
        finally:
            dur = int(max(0.0, (time.monotonic() - t0) * 1000))
            try:
                await m.rpc(
                    "rc7_cron_finish_execution",
                    {
                        "p_run_id": run_id,
                        "p_status": overall_status,
                        "p_duration_ms": dur,
                        "p_workloads": workloads,
                        "p_error": overall_error,
                    },
                )
            except Exception:
                log.warning("SAGI_CRON finish receipt failed run_id=%s", run_id)
