"""Read-only monitoring for continuous-worker and Supabase-scheduled execution modes."""
from datetime import datetime, timedelta, timezone
import hmac
import os
from typing import Annotated, Any
from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse

if __package__:
    from . import admin, automation, billing, cron_worker, gmail, marketing, notifications, telephony
else:
    import admin, automation, billing, cron_worker, gmail, marketing, notifications, telephony

router = APIRouter()
HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
REQUIRED_LOOPS = {"email", "receipts", "notifications", "billing", "recovery", "email_monitor", "voice_0", "marketing", "inbound_retention"}


def assess(snapshot):
    """Conservative classification for continuous worker mode."""
    worker = snapshot.get("worker") if isinstance(snapshot, dict) and snapshot.get("result") == "ok" else None
    if not isinstance(worker, dict):
        return "missing", {}
    age = worker.get("age_seconds")
    if type(age) is not int or age < 0 or age >= 90 or worker.get("lease_valid") is not True:
        return "offline", {}
    raw = worker.get("loops")
    if not isinstance(raw, dict):
        return "degraded", {}
    loops = {}
    expected = REQUIRED_LOOPS | {f"voice_{i}" for i in range(1, 8) if f"voice_{i}" in raw}
    if "voice_independent" in raw or telephony.independent_enabled():
        expected.add("voice_independent")
    for name in sorted(expected):
        state = raw.get(name)
        if not isinstance(state, dict):
            loops[name] = "unknown"
            continue
        status = state.get("state")
        running = state.get("running_seconds")
        completed = state.get("completed_age_seconds")
        failures = state.get("failures")
        if type(failures) is not int or failures < 0:
            loops[name] = "unknown"
        elif failures or status == "error":
            loops[name] = "error"
        elif (type(running) is int and running + age >= 300) or (
            type(completed) is int and completed + age >= (3900 if name == "inbound_retention" else 300)
        ):
            loops[name] = "stalled"
        elif status in ("ok", "disabled", "deferred") and type(completed) is int and completed >= 0:
            loops[name] = status
        elif status == "starting":
            loops[name] = "starting"
        else:
            loops[name] = "unknown"
    overall = "healthy" if all(s in ("ok", "disabled") for s in loops.values()) else "degraded"
    return overall, loops


def _parse_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def disabled_capabilities() -> list[str]:
    disabled = []
    v = cron_worker.voice_runtime_status()
    if not v["ready"]:
        disabled.append("voice_calls (ENABLE_LIVE_VOICE=false or POSIX spool unavailable)")
    if not automation.live_auto():
        disabled.append("auto_email (ENABLE_LIVE_EMAIL / ENABLE_AUTO_EMAIL off)")
    if os.getenv("ENABLE_STANDARD_EMAIL", "").strip().lower() == "true" and cron_worker.render_free_hosting():
        disabled.append("standard_email_smtp (Render Free blocks outbound ports 25/465/587)")
    elif os.getenv("ENABLE_STANDARD_EMAIL", "").strip().lower() != "true":
        disabled.append("standard_email (ENABLE_STANDARD_EMAIL off)")
    if not marketing.dispatch_enabled():
        disabled.append("marketing_dispatch (ENABLE_MARKETING_DISPATCH off)")
    if not notifications.push_enabled():
        disabled.append("push_notifications (ENABLE_PUSH off)")
    if not billing.payment_enabled():
        disabled.append("billdesk_checkout (ENABLE_BILLDESK off)")
    return disabled


def assess_scheduled(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Honest scheduled execution classification combining cron runs, pg_net HTTP receipts, and worker execution."""
    sched = snapshot.get("scheduler") if isinstance(snapshot.get("scheduler"), dict) else {}
    cron = snapshot.get("cron") if isinstance(snapshot.get("cron"), dict) else {}
    http_del = snapshot.get("http_delivery") if isinstance(snapshot.get("http_delivery"), dict) else {}
    last_http = http_del.get("last_response") if isinstance(http_del.get("last_response"), dict) else None
    queues = snapshot.get("queues") if isinstance(snapshot.get("queues"), dict) else {}

    jobs = cron.get("jobs") if isinstance(cron.get("jobs"), list) else []
    recent_runs = cron.get("recent_runs") if isinstance(cron.get("recent_runs"), list) else []
    active_jobs = [j for j in jobs if isinstance(j, dict) and j.get("active") is True]
    dispatcher_active = any(j.get("jobname") == "sagi_cron_dispatcher" for j in active_jobs)

    last_tick_dt = _parse_iso(sched.get("last_cron_tick_at"))
    tick_age = sched.get("tick_age_seconds")
    if type(tick_age) is not int or tick_age < 0:
        tick_age = (
            max(0, int((datetime.now(timezone.utc) - last_tick_dt).total_seconds()))
            if last_tick_dt is not None
            else None
        )
    http_queued_age = sched.get("http_queued_age_seconds")
    completed_age = sched.get("completed_age_seconds")
    last_outcome = sched.get("last_outcome")
    workloads_raw = sched.get("workloads") if isinstance(sched.get("workloads"), dict) else {}
    workloads = {
        k: str(v.get("status", "unknown")) if isinstance(v, dict) else str(v)
        for k, v in workloads_raw.items()
    }

    last_queued_dt = _parse_iso(sched.get("last_http_queued_at"))
    last_invoked_dt = _parse_iso(sched.get("last_invoked_at"))
    last_completed_dt = _parse_iso(sched.get("last_completed_at"))
    next_scheduled_at = (
        (last_tick_dt + timedelta(seconds=60)).astimezone(timezone.utc).isoformat()
        if dispatcher_active and last_tick_dt is not None
        else None
    )

    last_http_status = last_http.get("status_code") if last_http else None
    last_http_timed_out = bool(last_http.get("timed_out")) if last_http else False
    last_http_error = last_http.get("error_msg") if last_http else None
    last_http_at = last_http.get("created") if last_http else None
    last_http_id = last_http.get("id") if last_http else None

    http_failed = bool(
        last_http is not None
        and (
            last_http_timed_out
            or last_http_error
            or (isinstance(last_http_status, int) and last_http_status >= 400)
            or (last_http_status is None)
        )
    )
    # Detect queued pg_net HTTP request that matches last_http_request_id and failed, OR never reached Render within 90s.
    pending_http_unanswered = bool(
        last_queued_dt is not None
        and (last_invoked_dt is None or last_invoked_dt < last_queued_dt)
        and (last_http is None or last_http_id != sched.get("last_http_request_id"))
    )
    latest_cron_run_failed = bool(
        recent_runs and isinstance(recent_runs[0], dict) and recent_runs[0].get("status") == "failed"
    )

    oldest_overdue_sec = queues.get("oldest_overdue_seconds")
    tick_delay = max(0, int(tick_age) - 90) if isinstance(tick_age, int) else None
    execution_delay_seconds = (
        max(int(oldest_overdue_sec or 0), int(tick_delay or 0))
        if (oldest_overdue_sec is not None or tick_delay is not None)
        else None
    )

    enabled_flag = cron_worker.scheduled_enabled()
    scheduler_db_enabled = bool(sched.get("scheduler_enabled")) or dispatcher_active

    if not enabled_flag and not scheduler_db_enabled:
        sched_status = "disabled"
    elif cron.get("installed") is False and enabled_flag:
        sched_status = "unavailable"
    elif not dispatcher_active and not bool(sched.get("scheduler_enabled")):
        sched_status = "disabled"
    elif last_outcome in ("paused", "maintenance"):
        sched_status = last_outcome
    elif (
        http_failed
        or latest_cron_run_failed
        or last_outcome in ("error", "timeout_uncertain")
        or any(v in ("error", "timeout_uncertain") for v in workloads.values())
        or (pending_http_unanswered and isinstance(http_queued_age, int) and http_queued_age >= 90)
        or (isinstance(oldest_overdue_sec, int) and oldest_overdue_sec >= 600)
    ):
        sched_status = "degraded"
    elif (
        not dispatcher_active
        or tick_age is None
        or (isinstance(tick_age, int) and tick_age >= 120)
        or (isinstance(oldest_overdue_sec, int) and oldest_overdue_sec >= 120)
        or (pending_http_unanswered and isinstance(http_queued_age, int) and http_queued_age >= 25)
    ):
        sched_status = "delayed"
    elif last_completed_dt is not None and last_outcome in ("processed", "partial") and (
        last_queued_dt is None or last_completed_dt >= last_queued_dt
    ):
        sched_status = "operational"
    else:
        sched_status = "idle"

    return {
        "scheduler_status": sched_status,
        "scheduler_enabled": enabled_flag,
        "cron_installed": bool(cron.get("installed")),
        "cron_active_jobs": len(active_jobs),
        "mailbox_sync_interval_sec": sched.get("mailbox_sync_interval_sec", cron_worker.mailbox_sync_interval_sec()),
        "http_timeout_ms": sched.get("http_timeout_ms", cron_worker.http_timeout_ms()),
        "last_cron_tick_at": sched.get("last_cron_tick_at"),
        "last_http_queued_at": sched.get("last_http_queued_at"),
        "last_http_request_id": sched.get("last_http_request_id"),
        "last_http_status": last_http_status,
        "last_http_timed_out": last_http_timed_out,
        "last_http_error": last_http_error,
        "last_http_responded_at": last_http_at,
        "last_successful_invocation": sched.get("last_invoked_at"),
        "last_completed_execution": sched.get("last_completed_at"),
        "last_outcome": last_outcome,
        "last_duration_ms": sched.get("last_duration_ms"),
        "last_error": sched.get("last_error"),
        "tick_age_seconds": tick_age,
        "completed_age_seconds": completed_age,
        "next_scheduled_execution": next_scheduled_at,
        "execution_delay_seconds": execution_delay_seconds,
        "pending_job_count": queues.get("pending_jobs"),
        "oldest_overdue_job": queues.get("oldest_overdue_at"),
        "oldest_overdue_seconds": oldest_overdue_sec,
        "failed_dispatches": queues.get("failed_dispatches"),
        "uncertain_dispatches": queues.get("uncertain_dispatches"),
        "disabled_capabilities": disabled_capabilities(),
        "workloads": workloads,
    }


def classify_execution(snapshot: dict[str, Any]) -> tuple[str, str, dict[str, str], dict[str, Any]]:
    worker_state, loops = assess(snapshot)
    sched_report = assess_scheduled(snapshot)
    worker = snapshot.get("worker") if isinstance(snapshot.get("worker"), dict) else None
    if isinstance(worker, dict) and worker.get("lease_valid") is True and isinstance(worker.get("age_seconds"), int) and worker["age_seconds"] < 90:
        return "continuous_worker", worker_state, loops, sched_report
    if cron_worker.scheduled_enabled() or isinstance(snapshot.get("scheduler"), dict):
        s_status = sched_report["scheduler_status"]
        if s_status == "disabled":
            return "disabled", "disabled", sched_report["workloads"] or loops, sched_report
        if s_status == "unavailable":
            return "unavailable", "unavailable", sched_report["workloads"] or loops, sched_report
        return "scheduled", s_status, sched_report["workloads"] or loops, sched_report
    return "continuous_worker" if worker_state != "missing" else "disabled", worker_state, loops, sched_report


async def _fetch_monitoring_data(rpc, actor_uid: str | None) -> dict[str, Any]:
    if cron_worker.scheduled_enabled():
        try:
            snap = await rpc("rc7_cron_monitoring_snapshot", {})
            if isinstance(snap, dict) and snap.get("result") == "ok":
                return snap
        except HTTPException:
            pass
    if actor_uid is not None:
        return await rpc("operations_overview", {"p_actor": actor_uid})
    return await rpc("operations_worker_snapshot", {})


@router.get("/admin/api/operations")
async def overview(authorization: Annotated[str | None, Header()] = None):
    uid = await admin.actor(authorization)
    data = await _fetch_monitoring_data(gmail.core().rpc, uid)
    if not isinstance(data, dict):
        raise HTTPException(503, "Monitoring unavailable")
    if data.get("result") != "ok":
        return admin.result(data)
    mode, state, loops, sched_report = classify_execution(data)
    counts = data.get("counts")
    keys = (
        "mailbox_attention",
        "mailbox_unverified_or_stale",
        "new_leads_over_15m",
        "held_calls_over_15m",
        "uncertain_emails",
        "uncertain_calls",
        "uncertain_payments",
        "overdue_invoices",
        "unmetered_draft_invoices",
    )
    if not isinstance(counts, dict) or any(type(counts.get(k)) is not int or counts[k] < 0 for k in keys):
        raise HTTPException(503, "Monitoring unavailable")
    return JSONResponse(
        {
            "result": "ok",
            "execution_mode": mode,
            "worker_state": state,
            "loops": loops,
            "counts": {k: counts[k] for k in keys},
            "scheduler": sched_report,
        },
        headers=HEADERS,
    )


@router.get("/ops/health")
async def watchdog(authorization: Annotated[str | None, Header()] = None):
    secret = os.getenv("SAGI_MONITOR_TOKEN", "")
    if len(secret) < 43 or not authorization or not hmac.compare_digest(authorization.encode(), ("Bearer " + secret).encode()):
        raise HTTPException(404, "Not found", headers=HEADERS)
    try:
        data = await _fetch_monitoring_data(gmail.core().rpc, None)
        if isinstance(data, dict) and "scheduler" not in data and not cron_worker.scheduled_enabled():
            state, _ = assess(data)
            return JSONResponse({"status": state}, status_code=200 if state == "healthy" else 503, headers=HEADERS)
        mode, state, _, sched_report = classify_execution(data if isinstance(data, dict) else {})
        ok = state in ("operational", "idle")
        return JSONResponse(
            {
                "status": state,
                "execution_mode": mode,
                "scheduler_status": sched_report["scheduler_status"],
                "last_http_status": sched_report["last_http_status"],
                "last_http_timed_out": sched_report["last_http_timed_out"],
                "last_http_error": sched_report["last_http_error"],
                "last_successful_invocation": sched_report["last_successful_invocation"],
                "last_completed_execution": sched_report["last_completed_execution"],
                "pending_job_count": sched_report["pending_job_count"],
                "oldest_overdue_seconds": sched_report["oldest_overdue_seconds"],
                "execution_delay_seconds": sched_report["execution_delay_seconds"],
                "next_scheduled_execution": sched_report["next_scheduled_execution"],
                "disabled_capabilities": sched_report["disabled_capabilities"],
            },
            status_code=200 if ok else 503,
            headers=HEADERS,
        )
    except Exception:
        state = "unavailable"
        if not cron_worker.scheduled_enabled():
            return JSONResponse({"status": state}, status_code=503, headers=HEADERS)
        return JSONResponse({"status": state, "execution_mode": "unavailable"}, status_code=503, headers=HEADERS)
