"""Optional Indian mobile OTP via existing Exotel SMS account. No retries on uncertain sends."""
import os,re,secrets,uuid
import httpx
from fastapi import HTTPException,Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel,ConfigDict,Field,ValidationError
if __package__: from . import contact_verification as email
else: import contact_verification as email


def settings():
    if os.getenv('ENABLE_PUBLIC_PHONE_VERIFICATION','').lower()!='true': return None
    ec=email.settings()
    if not ec: raise HTTPException(503,'Phone verification unavailable')
    return sms_config(ec[2])


def sms_config(secret):
    sid,key,token,host,sender,entity,template,body=[os.getenv(k,'').strip() for k in ('EXOTEL_ACCOUNT_SID','EXOTEL_API_KEY','EXOTEL_API_TOKEN','VERIFICATION_SMS_HOST','VERIFICATION_SMS_SENDER','VERIFICATION_SMS_DLT_ENTITY','VERIFICATION_SMS_DLT_TEMPLATE','VERIFICATION_SMS_BODY')]
    if (not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',sid) or not key or not token or host not in ('api.exotel.com','api.in.exotel.com') or not re.fullmatch(r'[A-Za-z0-9]{6}',sender) or not re.fullmatch(r'[0-9]{5,32}',entity) or not re.fullmatch(r'[0-9]{5,32}',template) or body.count('{code}')!=1 or len(body)>150 or not body.isascii()):
        raise HTTPException(503,'Phone verification unavailable')
    if len(secret)<43: raise HTTPException(503,'Phone verification unavailable')
    return sid,key,token,host,sender,entity,template,body,secret


async def send_code(config, phone, code):
    sid,key,token,host,sender,entity,template,body,_=config
    async with httpx.AsyncClient(timeout=5,follow_redirects=False) as client:
        response=await client.post(f'https://{host}/v1/Accounts/{sid}/Sms/send.json',auth=(key,token),data={'From':sender,'To':phone,'Body':body.replace('{code}',code),'DltEntityId':entity,'DltTemplateId':template,'SMSType':'transactional'})
        response.raise_for_status()
        result=response.json().get('SMSMessage',{})
        return isinstance(result,dict) and isinstance(result.get('Sid'),str) and bool(result['Sid']) and result.get('Status') in ('queued','sending','submitted','sent')


def proof(secret,site,event,code): return email.digest(secret,f'phone-code:v1:{site}:{event}:{code}')


async def issue(site,event):
    try:
        cfg=settings()
        if cfg is None or os.getenv('ENABLE_USAGE_GUARD','').lower()!='true': return False
        secret=cfg[8]
        code=f'{secrets.randbelow(100_000_000):08d}'
        reserved=await email.core().rpc('public_phone_reserve_rc6',{'p_site':str(site),'p_event':str(event),'p_code_hash':proof(secret,site,event,code)})
        phone=reserved.get('phone','')
        if reserved.get('result')!='reserved' or not isinstance(phone,str) or not re.fullmatch(r'\+91[6-9][0-9]{9}',phone): return False
        accepted=await send_code(cfg,phone,code)
        if accepted:
            await email.core().rpc('commercial_record_unit', {'p_business': reserved['business_id'], 'p_kind': 'sms', 'p_source': str(event)})
        return accepted
    except (HTTPException,httpx.HTTPError,ValueError,AttributeError,TypeError): return False


async def release(site,event):
    # Deployment-wide switch AND operator-approved site in SQL, plus financial and consent gates.
    phone_flags = ('ENABLE_PUBLIC_VERIFIED_RELEASE','ENABLE_PUBLIC_BOT_CHECK','ENABLE_USAGE_GUARD',
                   'ENABLE_PUBLIC_EMAIL_VERIFICATION','ENABLE_PUBLIC_PHONE_VERIFICATION',
                   'ENABLE_RC7_REVIEW','ENABLE_RC7_PHONE_PLANNING')
    if all(os.getenv(k,'').lower()=='true' for k in phone_flags):
        try:
            outcome=await email.core().rpc('rc7_website_phone_release',{'p_site':str(site),'p_event':str(event)})
            if outcome.get('result')!='other_channel':
                return outcome.get('result')=='released'
        except (HTTPException,httpx.HTTPError,ValueError,AttributeError):
            return False
    if not all(os.getenv(k,'').lower()=='true' for k in ('ENABLE_PUBLIC_VERIFIED_RELEASE','ENABLE_USAGE_GUARD','ENABLE_PUBLIC_EMAIL_VERIFICATION','ENABLE_PUBLIC_BOT_CHECK','ENABLE_LIVE_EMAIL','ENABLE_AUTO_EMAIL')): return False
    try:
        if not email.settings(): return False
        result=await email.core().rpc('public_release_verified',{'p_site':str(site),'p_event':str(event)})
        return result.get('result')=='released'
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
    result=await email.core().rpc('public_phone_confirm',{'p_site':str(site),'p_event':str(data.event_id),'p_code_hash':proof(cfg[8],site,data.event_id,data.code)})
    ok=result.get('result')=='verified'
    status='released' if ok and await release(site,data.event_id) else 'verified' if ok else 'invalid'
    return JSONResponse({'status':status},status_code=200 if ok else 400,headers={'Cache-Control':'no-store'})
