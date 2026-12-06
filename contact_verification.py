"""Optional transactional email proof. Never releases a lead or authorizes calls."""
import hashlib,hmac,os,re,secrets,uuid
import httpx
from fastapi import HTTPException,Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel,ConfigDict,Field,ValidationError
if __package__: from . import public_protection
else: import public_protection

URL='https://api.resend.com/emails'
def core():
    if __package__: from . import main
    else: import main
    return main

def settings():
    if os.getenv('ENABLE_PUBLIC_EMAIL_VERIFICATION','').lower()!='true': return None
    key=os.getenv('VERIFICATION_EMAIL_API_KEY','').strip()
    sender=os.getenv('VERIFICATION_EMAIL_FROM','').strip()
    secret=os.getenv('VERIFICATION_HMAC_SECRET','').strip()
    if not public_protection.settings() or not key or not re.fullmatch(r'[^\s@,<>]+@[^\s@,<>]+\.[^\s@,<>]+',sender) or len(secret)<43:
        raise HTTPException(503,'Email verification unavailable')
    return key,sender,secret

def digest(secret,value): return hmac.new(secret.encode(),value.encode(),hashlib.sha256).hexdigest()
def proof(secret,site,event,code): return digest(secret,f'email-code:v1:{site}:{event}:{code}')

async def issue(site,event,email):
    # Caller must have obtained an accepted result after successful bot verification.
    # Never retry an uncertain provider delivery. Keep the lead held for manual review.
    try:
        cfg=settings()
        if cfg is None or os.getenv('ENABLE_USAGE_GUARD','').lower()!='true': return False
        key,sender,secret=cfg
        code=f'{secrets.randbelow(100_000_000):08d}'
        reserved=await core().rpc('public_email_reserve_rc6',{'p_site':str(site),'p_event':str(event),'p_email':email,'p_recipient_hash':digest(secret,'recipient:v1:'+email.lower()),'p_code_hash':proof(secret,site,event,code)})
        if reserved.get('result')!='reserved': return False
        async with httpx.AsyncClient(timeout=5,follow_redirects=False) as client:
            r=await client.post(URL,headers={'Authorization':'Bearer '+key,'Idempotency-Key':f'sagi-verify/{site}/{event}'},json={'from':sender,'to':[email],'subject':'Confirm your enquiry email','text':f'Your Sagi enquiry verification code is {code}. Enter it on the form you just submitted within 10 minutes. If you did not submit an enquiry, ignore this message. This code does not authorize phone calls.'})
            r.raise_for_status()
            data=r.json()
            accepted = isinstance(data,dict) and isinstance(data.get('id'),str) and bool(data['id'])
            if accepted:
                await core().rpc('commercial_record_unit', {'p_business': reserved['business_id'], 'p_kind': 'verification_email', 'p_source': str(event)})
            return accepted
    except (HTTPException,httpx.HTTPError,ValueError,AttributeError): return False

class Confirmation(BaseModel):
    model_config=ConfigDict(extra='forbid')
    event_id:uuid.UUID
    code:str=Field(pattern=r'^[0-9]{8}$')

async def confirm(site,request:Request):
    cfg=settings()
    if cfg is None: raise HTTPException(404,'Verification unavailable')
    if request.headers.get('content-type','').split(';')[0].lower()!='application/json': raise HTTPException(415,'JSON required')
    raw=bytearray()
    async for chunk in request.stream():
        if len(raw)+len(chunk)>1024: raise HTTPException(413,'Payload too large')
        raw.extend(chunk)
    try: data=Confirmation.model_validate_json(bytes(raw))
    except ValidationError: raise HTTPException(422,'Invalid verification request')
    result=await core().rpc('public_email_confirm',{'p_site':str(site),'p_event':str(data.event_id),'p_code_hash':proof(cfg[2],site,data.event_id,data.code)})
    ok=result.get('result')=='verified'
    status='verified' if ok else 'invalid'
    if ok:
        if __package__: from . import phone_verification
        else: import phone_verification
        if await phone_verification.issue(site,data.event_id): status='phone_verification_required'
        elif await phone_verification.release(site,data.event_id): status='released'
    return JSONResponse({'status':status},status_code=200 if ok else 400,headers={'Cache-Control':'no-store'})
