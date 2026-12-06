"""Safe provider error classification and owner-initiated mailbox health checks.
No messages are read or sent by a health check. Never expose raw upstream errors.
"""
from datetime import datetime, timezone
import logging
from fastapi import HTTPException

log=logging.getLogger('uvicorn.error')
CODES={
 'servicedisabled':'service_disabled','accessnotconfigured':'service_disabled',
 'apidisabled':'service_disabled','mailservicenotenabled':'mailbox_unavailable',
 'mailboxnotenabledforrestapi':'mailbox_unavailable','errorinvaliduser':'mailbox_unavailable',
 'invalidgrant':'reauthorization_required','interactionrequired':'reauthorization_required',
 'consentrequired':'reauthorization_required','invalidauthenticationtoken':'reauthorization_required',
 'invalidclient':'provider_configuration','unauthorizedclient':'provider_configuration',
 'invalidscope':'provider_configuration','unsupportedgranttype':'provider_configuration',
 'accesstokenscopeinsufficient':'permission_required','insufficientpermissions':'permission_required',
 'authorizationrequestdenied':'permission_required','erroraccessdenied':'permission_required',
 'insufficientclaims':'administrator_approval','domainpolicy':'administrator_approval',
 'adminpolicyenforced':'administrator_approval','accessdenied':'permission_required',
 'ratelimitexceeded':'rate_limited','userratelimitexceeded':'rate_limited',
 'dailylimitexceeded':'rate_limited','toomanyrequests':'rate_limited','resourceexhausted':'rate_limited',
 'throttledrequest':'rate_limited','activitylimitreached':'rate_limited',
 'failedprecondition':'mailbox_unavailable',
}
MESSAGES={
 'service_disabled':'The email provider API is not enabled. Contact Sagi support.',
 'mailbox_unavailable':'This mailbox is not available through the provider API. Check your mailbox license or contact support.',
 'reauthorization_required':'Email authorization has expired or been revoked. Reconnect the same mailbox without disconnecting it.',
 'provider_configuration':'The email provider configuration needs attention. Contact Sagi support.',
 'permission_required':'The email provider refused required permissions. Check consent and administrator settings.',
 'administrator_approval':'Your organization may require administrator approval for email access.',
 'rate_limited':'The email provider is temporarily limiting requests. Try again later.',
 'provider_unavailable':'The email provider is temporarily unavailable. Try again later.',
 'mailbox_mismatch':'The provider returned a different mailbox. Contact support before changing the connection.',
 'connection_changed':'The connection changed during the check. Refresh and try again.',
 'database_unavailable':'The connection could not be checked. Try again later or contact support.',
 'unknown':'The email provider refused the request. Contact Sagi support.',
}

def safe_code(value):
    if not isinstance(value,str):return None
    return CODES.get(''.join(c for c in value.lower() if c.isalnum()))

def classify(status,payload):
    # Modern Google ErrorInfo, legacy Google errors, Microsoft innerError, OAuth errors.
    if isinstance(payload,dict):
        err=payload.get('error')
        if isinstance(err,str):
            if safe_code(err):return safe_code(err)
        elif isinstance(err,dict):
            candidates=[]
            for key in ('details','errors'):
                vals=err.get(key)
                if isinstance(vals,list):
                    candidates.extend(v.get('reason') for v in vals[:20] if isinstance(v,dict))
            node=err
            for _ in range(5):
                if not isinstance(node,dict):break
                candidates.append(node.get('code'));node=node.get('innerError') or node.get('innererror')
            for c in candidates:
                if safe_code(c):return safe_code(c)
    if status==401:return 'reauthorization_required'
    if status==429:return 'rate_limited'
    if status>=500:return 'provider_unavailable'
    return 'unknown'

class ProviderFailure(HTTPException):
    def __init__(self,reason,status=502):
        self.reason=reason if reason in MESSAGES else 'unknown'
        super().__init__(status,MESSAGES[self.reason])

def response_failure(response,provider,operation):
    try:payload=response.json()
    except (ValueError,TypeError):payload=None
    reason=classify(response.status_code,payload)
    # Fixed values only; never request URL, headers, raw provider JSON, or identifiers.
    log.warning('SAGI_EMAIL_PROVIDER provider=%s operation=%s status=%s reason=%s',provider,operation,response.status_code,reason)
    return ProviderFailure(reason,429 if reason=='rate_limited' else 502)

def result(state,reason=None):
    return {'health':state,'reason':reason,'message':MESSAGES.get(reason,'Mailbox access verified.'),'checked_at':datetime.now(timezone.utc).isoformat(),'external_actions':False}
