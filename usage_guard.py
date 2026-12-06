"""Conservative pre-dispatch reservation. Never release a possibly spent attempt."""
import logging
import os
from uuid import UUID
from fastapi import HTTPException
if __package__: from . import gmail
else: import gmail
log = logging.getLogger('sagi.usage')

async def reserve(business, kind, source):
    # Explicit rollout gate; disabled protection blocks paid operations.
    if os.getenv('ENABLE_USAGE_GUARD','').lower() != 'true':
        raise HTTPException(503, 'Usage protection disabled; no new action submitted')
    try:
        if kind not in ('ai','email','call','whatsapp'): raise ValueError('invalid kind')
        result = await gmail.core().rpc('usage_reserve_rc6', {
            'p_business': str(UUID(str(business))), 'p_kind': kind,
            'p_source': str(UUID(str(source)))})
    except Exception:
        log.warning('SAGI_USAGE reservation unavailable kind=%s', kind)
        raise HTTPException(503, 'Usage protection unavailable; no new action submitted') from None
    if result == 'ok': return
    reason = result if isinstance(result,str) and result in ('limit','overdue','unpaid','expired','suspended','duplicate','not_configured','invalid') else 'unavailable'
    log.warning('SAGI_USAGE reservation blocked kind=%s reason=%s',kind,reason)
    raise HTTPException(402 if reason in ('unpaid','expired') else 403 if reason=='suspended' else 429 if reason=='limit' else 409 if reason in ('overdue','duplicate') else 503,
                        'Usage protection blocked this action: '+reason)
