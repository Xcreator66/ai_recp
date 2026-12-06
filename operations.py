"""Read-only monitoring. External watchdog uses an independent scoped secret."""
import hmac
import os
from typing import Annotated
from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse
if __package__:
    from . import gmail, admin, telephony
else:
    import gmail, admin, telephony
router = APIRouter()
HEADERS = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
REQUIRED_LOOPS = {'email', 'receipts', 'notifications', 'billing', 'recovery', 'email_monitor', 'voice_0', 'marketing', 'inbound_retention'}

def assess(snapshot):
    """Conservative classification: missing/malformed evidence is not healthy."""
    worker = snapshot.get('worker') if isinstance(snapshot, dict) and snapshot.get('result') == 'ok' else None
    if not isinstance(worker, dict):
        return 'missing', {}
    age = worker.get('age_seconds')
    if type(age) is not int or age < 0 or age >= 90 or worker.get('lease_valid') is not True:
        return 'offline', {}
    raw = worker.get('loops')
    if not isinstance(raw, dict):
        return 'degraded', {}
    loops = {}
    expected = REQUIRED_LOOPS | {f'voice_{i}' for i in range(1,8) if f'voice_{i}' in raw}
    if 'voice_independent' in raw or telephony.independent_enabled():
        expected.add('voice_independent')
    for name in sorted(expected):
        state = raw.get(name)
        if not isinstance(state, dict):
            loops[name] = 'unknown'; continue
        status = state.get('state')
        running = state.get('running_seconds')
        completed = state.get('completed_age_seconds')
        failures = state.get('failures')
        if type(failures) is not int or failures < 0:
            loops[name] = 'unknown'
        elif failures or status == 'error':
            loops[name] = 'error'
        elif (type(running) is int and running + age >= 300) or (
            type(completed) is int and completed + age >= (3900 if name == 'inbound_retention' else 300)
        ):
            loops[name] = 'stalled'
        elif status in ('ok','disabled','deferred') and type(completed) is int and completed >= 0:
            loops[name] = status
        elif status == 'starting':
            loops[name] = 'starting'
        else:
            loops[name] = 'unknown'
    overall = 'healthy' if all(s in ('ok','disabled') for s in loops.values()) else 'degraded'
    return overall, loops

@router.get('/admin/api/operations')
async def overview(authorization: Annotated[str|None, Header()] = None):
    uid = await admin.actor(authorization)
    data = await gmail.core().rpc('operations_overview', {'p_actor': uid})
    if not isinstance(data, dict):
        raise HTTPException(503, 'Monitoring unavailable')
    if data.get('result') != 'ok':
        return admin.result(data)
    state, loops = assess(data)
    # Do not return arbitrary worker status fields or provider error bodies.
    counts = data.get('counts')
    keys = ('mailbox_attention','mailbox_unverified_or_stale','new_leads_over_15m','held_calls_over_15m','uncertain_emails','uncertain_calls','uncertain_payments','overdue_invoices','unmetered_draft_invoices')
    if not isinstance(counts, dict) or any(type(counts.get(k)) is not int or counts[k]<0 for k in keys):
        raise HTTPException(503, 'Monitoring unavailable')
    return JSONResponse({'result':'ok','worker_state':state,'loops':loops,'counts':{k:counts[k] for k in keys}},headers=HEADERS)

@router.get('/ops/health')
async def watchdog(authorization: Annotated[str|None, Header()] = None):
    secret = os.getenv('SAGI_MONITOR_TOKEN','')
    if len(secret) < 43 or not authorization or not hmac.compare_digest(authorization.encode(), ('Bearer '+secret).encode()):
        raise HTTPException(404, 'Not found', headers=HEADERS)
    try:
        data = await gmail.core().rpc('operations_worker_snapshot', {})
        state, _ = assess(data)
    except Exception:
        state = 'unavailable'
    return JSONResponse({'status':state}, status_code=200 if state=='healthy' else 503,headers=HEADERS)
