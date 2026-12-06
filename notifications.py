"""Owner alerts via FCM HTTP v1; private activity feed remains available without push."""
import asyncio,os,re
from typing import Annotated
from uuid import UUID
import httpx
from fastapi import APIRouter,Header,HTTPException
from pydantic import BaseModel,ConfigDict,StrictBool,Field
if __package__:
    from . import cron_worker, gmail
else:
    import cron_worker, gmail
router=APIRouter()

def core():return gmail.core()
def push_enabled():return os.getenv('ENABLE_PUSH','').lower()=='true'
class Settings(BaseModel):
    model_config=ConfigDict(extra='forbid')
    push_enabled:StrictBool=False
    daily_enabled:StrictBool=False
    summary_hour:int=Field(default=18,ge=0,le=23,strict=True)
class Device(BaseModel):
    model_config=ConfigDict(extra='forbid')
    token:str=Field(min_length=20,max_length=4096,pattern=r'^[A-Za-z0-9_:.\-]+$')

def checked(r):
    if r.get('result')!='ok':raise HTTPException(403 if r.get('result')=='forbidden' else 409,'Notification operation unavailable')
    return gmail.no_cache(r)
async def manage(b,auth,action,**kwargs):
    m=core();uid=await m.user_id(auth)
    r=await m.rpc('notification_manage',{'p_user':uid,'p_business':str(b),'p_action':action,**kwargs})
    return checked({**r,'platform_enabled':push_enabled()})
@router.get('/workspaces/{business}/activity')
async def feed(business:UUID,authorization:Annotated[str|None,Header()]=None):
    m=core();uid=await m.user_id(authorization)
    raw = await m.rpc('notification_feed',{'p_user':uid,'p_business':str(business)})
    if isinstance(raw, dict) and raw.get('result') == 'ok':
        sanitized = {**raw, 'execution_mode': 'scheduled' if cron_worker.scheduled_enabled() else 'continuous_worker'}
        # Never expose global worker heartbeat timestamps or platform-wide worker state to tenant endpoints.
        if isinstance(sanitized.get('health'), dict):
            sanitized['health'] = {**sanitized['health'], 'worker': None}
        raw = sanitized
    return checked(raw)
@router.get('/workspaces/{business}/notifications')
async def status(business:UUID,authorization:Annotated[str|None,Header()]=None):return await manage(business,authorization,'status')
@router.put('/workspaces/{business}/notifications')
async def settings(business:UUID,body:Settings,authorization:Annotated[str|None,Header()]=None):return await manage(business,authorization,'settings',p_push=body.push_enabled,p_daily=body.daily_enabled,p_hour=body.summary_hour)
@router.post('/workspaces/{business}/notifications/register')
async def register(business:UUID,body:Device,authorization:Annotated[str|None,Header()]=None):return await manage(business,authorization,'register',p_token=body.token)
@router.post('/workspaces/{business}/notifications/unregister')
async def unregister(business:UUID,body:Device,authorization:Annotated[str|None,Header()]=None):return await manage(business,authorization,'unregister',p_token=body.token)
@router.post('/workspaces/{business}/notifications/revoke-all')
async def revoke(business:UUID,authorization:Annotated[str|None,Header()]=None):return await manage(business,authorization,'revoke_all')

def credentials():
    # Imported only for enabled delivery; ADC uses server service account or workload identity.
    import google.auth
    from google.auth.transport.requests import Request
    c,_=google.auth.default(scopes=['https://www.googleapis.com/auth/firebase.messaging']);c.refresh(Request());return c.token

def payload(token):
    # No lead identifiers, names, addresses, transcripts or business details on lock screens.
    return {'message':{'token':token,'notification':{'title':'AI Receptionist','body':'New activity. Open the app to review.'},'android':{'notification':{'channel_id':'receptionist-alerts','visibility':'PRIVATE'},'ttl':'3600s'}}}

async def send(token,access,project):
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r=await client.post(f'https://fcm.googleapis.com/v1/projects/{project}/messages:send',headers={'Authorization':f'Bearer {access}'},json=payload(token))
        if r.status_code==200 and isinstance(r.json().get('name'),str):return 'accepted',False
        if r.status_code in (400,404):
            details=r.json().get('error',{}).get('details',[])
            invalid=any(isinstance(d,dict) and d.get('errorCode')=='UNREGISTERED' for d in details)
            return 'rejected',invalid
        return ('uncertain' if r.status_code>=500 or r.status_code in (200,429) else 'rejected'),False
    except (httpx.HTTPError,ValueError,TypeError,AttributeError):return 'uncertain',False

async def cycle(email_ok=True,voice_ok=True):
    m=core();await m.rpc('notification_tick',{'p_email_ok':email_ok,'p_voice_ok':voice_ok})
    if not push_enabled():return 'disabled'
    project=os.getenv('FCM_PROJECT_ID','')
    if not re.fullmatch(r'[a-z][a-z0-9-]{4,62}',project):return 'not_configured'
    # Credential failure must not consume an outbox reservation.
    try:access=await asyncio.to_thread(credentials)
    except Exception:return 'credentials_unavailable'
    for _ in range(20):
        if not push_enabled():break
        r=await m.rpc('notification_claim',{})
        if r.get('result')!='ok':return 'idle'
        key={'p_event':r['event_id'],'p_device':r['device_id']}
        active=await m.rpc('notification_active',key)
        outcome,inactive=await send(r['token'],access,project) if active is True and push_enabled() else ('skipped',False)
        await m.rpc('notification_finish',{**key,'p_status':outcome,'p_inactive':inactive})
    return 'processed'
