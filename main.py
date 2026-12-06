import asyncio
from contextlib import asynccontextmanager
import hashlib
import hmac
import json
import os
import time
from uuid import UUID
from typing import Annotated
import httpx
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field, StrictBool, field_validator, model_validator, ValidationError

@asynccontextmanager
async def lifespan(app):
    if __package__: from . import call_results
    else: import call_results
    task=asyncio.create_task(call_results.replay_loop()) if os.getenv('VOICE_RESULT_SPOOL_DIR') else None
    try:yield
    finally:
        if task:
            task.cancel();await asyncio.gather(task,return_exceptions=True)

APP_VERSION = '1.1.0-rc7-development'
app = FastAPI(title='Sagi', version=APP_VERSION, docs_url=None, redoc_url=None, openapi_url=None,lifespan=lifespan)
if __package__: from .request_trace import RequestTrace
else: from request_trace import RequestTrace
app.add_middleware(RequestTrace)
MAX_BODY = 24_576

class Enquiry(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    event_id: UUID
    name: str = Field(min_length=1, max_length=120)
    email: EmailStr = Field(max_length=254)
    phone: str = Field(default='', max_length=32, pattern=r'^(?:\+?[0-9][0-9 ()-]{5,30})?$')
    subject: str = Field(min_length=1, max_length=200)
    enquiry: str = Field(min_length=1, max_length=8000)
    call_consent: StrictBool = False
    website_honeypot: str = Field(default='', max_length=200)
    @field_validator('name','subject','enquiry','phone')
    @classmethod
    def safe_text(cls, value):
        if any(ord(c)<32 and c not in '\n\t\r' for c in value): raise ValueError('invalid character')
        return value
    @model_validator(mode='after')
    def consent_requires_phone(self):
        if self.call_consent and not self.phone: raise ValueError('phone required for call consent')
        if self.website_honeypot: raise ValueError('spam rejected')
        return self

def config():
    url=os.environ.get('SUPABASE_URL','').rstrip('/')
    anon=os.environ.get('SUPABASE_PUBLISHABLE_KEY','')
    service=os.environ.get('SUPABASE_SERVICE_ROLE_KEY','')
    master=os.environ.get('WEBHOOK_MASTER_SECRET','')
    if not url.startswith('https://') or not anon or not service or len(master)<43:
        raise HTTPException(503,'Backend not configured')
    return url,anon,service,master

def signing_secret(master: str, key: UUID) -> str:
    return hmac.new(master.encode(), f'receptionist:v1:{key}'.encode(), hashlib.sha256).hexdigest()

def signature(secret: str, key: UUID, stamp: str, body: bytes) -> str:
    return hmac.new(secret.encode(), str(key).encode()+b'.'+stamp.encode()+b'.'+body, hashlib.sha256).hexdigest()

def fingerprint(payload: Enquiry) -> str:
    data=payload.model_dump(mode='json',exclude={'event_id','website_honeypot'})
    data['email']=data['email'].lower()
    return hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

async def rpc(name, params):
    url,_,service,_=config()
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r=await client.post(f'{url}/rest/v1/rpc/{name}',headers={'apikey':service,'Authorization':f'Bearer {service}'},json=params)
            r.raise_for_status()
            return None if r.status_code == 204 else r.json()
    except (httpx.HTTPError,ValueError): raise HTTPException(503,'Database unavailable; retry safely')

async def user_id(authorization):
    if not authorization or not authorization.startswith('Bearer '): raise HTTPException(401,'Sign in required')
    url,anon,_,_=config()
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r=await client.get(f'{url}/auth/v1/user',headers={'apikey':anon,'Authorization':authorization})
            if r.status_code in (401,403): raise HTTPException(401,'Invalid session')
            r.raise_for_status()
            data=r.json()
            if data.get('is_anonymous') or not data.get('email_confirmed_at'): raise HTTPException(403,'Verified email required')
            return str(UUID(data['id']))
    except (httpx.HTTPError,ValueError,KeyError): raise HTTPException(503,'Authentication unavailable')

@app.get('/health')
async def health():
    if __package__: from . import config_center
    else: import config_center
    cfg = await config_center.effective_config()
    maint = bool(cfg.get('maintenance_mode'))
    return {
        'version': APP_VERSION,
        'min_supported_app_version': cfg.get('min_supported_app_version', '1.1.0'),
        'maintenance_mode': maint,
        'ai_model': cfg.get('ai_model'),
        'live_email_enabled': os.getenv('ENABLE_LIVE_EMAIL', '').lower() == 'true',
        'automatic_sending': os.getenv('ENABLE_LIVE_EMAIL', '').lower() == 'true' and os.getenv('ENABLE_AUTO_EMAIL', '').lower() == 'true',
        'status': 'maintenance' if maint else 'running',
    }

async def manage(business_id, action, auth):
    uid=await user_id(auth)
    result=await rpc('website_manage',{'p_user':uid,'p_business':str(business_id),'p_action':action})
    if result.get('result')!='ok': raise HTTPException(403,'Owner access required')
    response={'enabled':result['enabled'],'key_id':result.get('key_id'),'last_event_at':result.get('last_event_at')}
    if action=='rotate': response['signing_secret']=signing_secret(config()[3],UUID(result['key_id']))
    return JSONResponse(response,headers={'Cache-Control':'no-store'})

@app.get('/workspaces/{business_id}/website')
async def website_status(business_id: UUID, authorization: Annotated[str|None,Header()]=None):
    return await manage(business_id,'status',authorization)
@app.post('/workspaces/{business_id}/website/rotate')
async def website_rotate(business_id: UUID, authorization: Annotated[str|None,Header()]=None):
    return await manage(business_id,'rotate',authorization)
@app.delete('/workspaces/{business_id}/website')
async def website_disable(business_id: UUID, authorization: Annotated[str|None,Header()]=None):
    return await manage(business_id,'disable',authorization)

@app.post('/hook/{key_id}')
async def website_hook(key_id: UUID, request: Request):
    if request.headers.get('content-type','').split(';')[0].lower()!='application/json': raise HTTPException(415,'JSON required')
    stamp=request.headers.get('x-receptionist-timestamp','')
    supplied=request.headers.get('x-receptionist-signature','')
    if not stamp.isascii() or not stamp.isdigit() or len(stamp)>12 or abs(time.time()-int(stamp))>300: raise HTTPException(401,'Invalid signature')
    if len(supplied)!=64 or any(c not in '0123456789abcdef' for c in supplied): raise HTTPException(401,'Invalid signature')
    body=bytearray()
    async for chunk in request.stream():
        if len(body)+len(chunk)>MAX_BODY: raise HTTPException(413,'Payload too large')
        body.extend(chunk)
    secret=signing_secret(config()[3],key_id)
    if not hmac.compare_digest(supplied,signature(secret,key_id,stamp,bytes(body))): raise HTTPException(401,'Invalid signature')
    try: payload=Enquiry.model_validate_json(bytes(body))
    except ValidationError: raise HTTPException(422,'Invalid enquiry')
    result=await rpc('website_accept',{'p_key':str(key_id),'p_event':str(payload.event_id),'p_fingerprint':fingerprint(payload),'p_payload':payload.model_dump(mode='json',exclude={'event_id','website_honeypot'})})
    state=result.get('result')
    if state=='invalid_key': raise HTTPException(401,'Invalid signature')
    if state=='rate_limited': raise HTTPException(429,'Try again later',headers={'Retry-After':'60'})
    if state not in ('accepted','duplicate'): raise HTTPException(503,'Intake unavailable')
    return JSONResponse({'status':state,'lead_id':result['lead_id'],'external_actions':False},status_code=202 if state=='accepted' else 200)

if __package__:
    from .gmail import router as gmail_router
else:
    from gmail import router as gmail_router
app.include_router(gmail_router)
if __package__: from .universal_email import router as email_router
else: from universal_email import router as email_router
app.include_router(email_router)

if __package__:
    from .email_engine import router as email_router
else:
    from email_engine import router as email_router
app.include_router(email_router)

if __package__:
    from .automation import router as automation_router
else:
    from automation import router as automation_router
app.include_router(automation_router)

if __package__:
    from .voice import router as voice_router
else:
    from voice import router as voice_router
app.include_router(voice_router)

if __package__:
    from .telephony import router as telephony_router
else:
    from telephony import router as telephony_router
app.include_router(telephony_router)

if __package__:
    from .notifications import router as notification_router
else:
    from notifications import router as notification_router
app.include_router(notification_router)

if __package__:
    from .billing import router as billing_router
else:
    from billing import router as billing_router
app.include_router(billing_router)

if __package__:
    from .admin import router as admin_router
else:
    from admin import router as admin_router
app.include_router(admin_router)

if __package__: from .email_recovery import router as recovery_router
else: from email_recovery import router as recovery_router
app.include_router(recovery_router)

if __package__: from .public_website import router as public_website_router
else: from public_website import router as public_website_router
app.include_router(public_website_router)

if __package__: from .account_lifecycle import router as account_router
else: from account_lifecycle import router as account_router
app.include_router(account_router)

if __package__:
    from .operations import router as operations_router
else:
    from operations import router as operations_router
app.include_router(operations_router)

if __package__: from . import standard_email
else: import standard_email
app.include_router(standard_email.router)

if __package__: from .marketing import router as marketing_router
else: from marketing import router as marketing_router
app.include_router(marketing_router)
if __package__:
    from . import numbers_service, customer_service
else:
    import numbers_service, customer_service
app.include_router(numbers_service.router)
app.include_router(customer_service.router)
if __package__: from . import media_upload
else: import media_upload
app.include_router(media_upload.router)

if __package__: from .commercial import router as commercial_router
else: from commercial import router as commercial_router
app.include_router(commercial_router)

# RC7 review APIs are explicitly opt-in; existing live workers remain RC6.
if __package__: from . import rc7_api
else: import rc7_api
app.include_router(rc7_api.router)
if __package__:
    from .rc7 import phone_proof
    from . import config_center, cron_worker
else:
    from rc7 import phone_proof
    import config_center, cron_worker
app.include_router(phone_proof.router)
app.include_router(config_center.router)
app.include_router(cron_worker.router)

@app.get('/release-capabilities')
async def release_capabilities():
    if __package__: from . import telephony
    else: import telephony
    registered = telephony.independent_enabled()
    return JSONResponse({'release':APP_VERSION,
        'rc7_review_enabled':rc7_api.enabled(),'rc7_phone_only_intake':rc7_api.phone_only_intake_enabled(),'rc7_dispatch_enabled':registered and telephony.cfg() is not None,
        'rc7_phone_planning':rc7_api.phone_planning_enabled(),
        'rc7_phone_proof':phone_proof.enabled() and rc7_api.phone_only_intake_enabled(),
        'rc7_email_only_intake':rc7_api.email_only_intake_enabled(),
        'rc7_campaign_scheduling':rc7_api.marketing.rc7_scheduling_enabled(),
        'rc7_campaign_dispatch':rc7_api.marketing.rc7_dispatch_enabled(),
        'rc7_usage_api':rc7_api.enabled(),'rc7_verified_review_api':rc7_api.phone_only_intake_enabled(),
        'rc7_phone_dispatch_adapter_present':True,'rc7_phone_worker_registered':registered,
        'execution_mode':'independent_phone_configured' if registered else 'rc6_unchanged'},headers={'Cache-Control':'no-store'})
