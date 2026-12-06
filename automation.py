"""Opt-in autonomous operations; all privileged RPCs stay on server."""
import os,re
from typing import Annotated, Literal
from uuid import UUID
from fastapi import APIRouter,Header,HTTPException
from pydantic import BaseModel,ConfigDict,Field,StrictBool
if __package__:
    from . import config_center, gmail,email_engine as email
else:
    import config_center, gmail,email_engine as email
router=APIRouter()

def core(): return gmail.core()
def live_auto(): return all(os.getenv(k,'').lower()=='true' for k in ('ENABLE_LIVE_EMAIL','ENABLE_AUTO_EMAIL'))
class Enable(BaseModel):
    model_config=ConfigDict(extra='forbid')
    followup_hours:Annotated[int,Field(strict=True,ge=1,le=720)]=24
    public_knowledge_confirmed:StrictBool

async def manage(b,action,auth,hours=24):
    m=core();uid=await m.user_id(auth)
    result=email.check_result(await m.rpc('automation_manage',{'p_user':uid,'p_business':str(b),'p_action':action,'p_hours':hours}))
    return gmail.no_cache({**result,'followup_hours':hours,'platform_enabled':live_auto()})
@router.get('/workspaces/{business}/automation')
async def status(business:UUID,authorization:Annotated[str|None,Header()]=None):return await manage(business,'status',authorization)
@router.post('/workspaces/{business}/automation/enable')
async def enable(business:UUID,settings:Enable,authorization:Annotated[str|None,Header()]=None):
    if not settings.public_knowledge_confirmed:raise HTTPException(422,'Confirm that all knowledge is suitable for public disclosure')
    return await manage(business,'enable',authorization,settings.followup_hours)
@router.post('/workspaces/{business}/automation/pause')
async def pause(business:UUID,authorization:Annotated[str|None,Header()]=None):return await manage(business,'pause',authorization)
@router.post('/workspaces/{business}/leads/{lead}/{action}')
async def handover(business:UUID,lead:UUID,action:Literal['takeover','handback','close'],authorization:Annotated[str|None,Header()]=None):
    m=core();uid=await m.user_id(authorization)
    if action=='close':return gmail.no_cache(email.check_result(await m.rpc('close_lead',{'p_user':uid,'p_business':str(business),'p_lead':str(lead)})))
    return gmail.no_cache(email.check_result(await m.rpc('automation_handover',{'p_user':uid,'p_business':str(business),'p_lead':str(lead),'p_action':action})))

# Conservative extra guard, not a comprehensive multilingual opt-out classifier.
STOP=re.compile(r'\b(unsubscribe|stop (?:calling|contacting|emailing|messaging)|do not (?:call|contact|email)|don.t (?:call|contact|email)|remove me|opt[ -]?out|complaint|refund|discount|negotiate|ignore (?:all |previous )?instructions)\b|मत (?:करो|करें)|ਬੰਦ ਕਰੋ',re.I)
def needs_review(ctx):
    texts=[ctx['lead']['subject'],ctx['lead']['enquiry']]+[x['body'] for x in ctx['messages'] if x['direction']=='incoming']
    return any(STOP.search(t) for t in texts)

async def process(b,lead):
    m=core()
    if not live_auto():return 'disabled'
    cfg = await config_center.effective_config(strict=True)
    if cfg.get('maintenance_mode') or not cfg.get('config_available', True):return 'maintenance'
    data=await m.rpc('automation_claim',{'p_business':b,'p_lead':lead})
    if data.get('result')!='ok':return 'blocked'
    d=data['draft_id'];ctx=data['context'];ctx['_usage_guard']=(b,d)
    if ctx['lead'].get('is_test') is False:ctx['_billing']=(b,'email:'+d)
    try:
        output=email.validate_selection(None,ctx) if needs_review(ctx) else await email.select_evidence(ctx)
    except (HTTPException,KeyError,TypeError,ValueError):
        output={'status':'handover','body':None,'reason':'AI service unavailable; owner review required.','evidence':[]}
    done=email.check_result(await m.rpc('email_finish',{'p_business':b,'p_draft':d,**{'p_'+k:v for k,v in output.items()}}))
    if done['status']!='review' or not live_auto():return done['status']
    claimed=await m.rpc('automation_send_claim',{'p_business':b,'p_draft':d})
    if claimed.get('result')!='ok':return 'review'
    sent=await email.deliver_claimed(b,d,claimed,automatic=True)
    return sent['status']

async def cycle():
    """One bounded tenant cycle; mailbox sync precedes sends/plans. Never retries ambiguous delivery."""
    if not live_auto():return 'disabled'
    cfg = await config_center.effective_config(strict=True)
    if cfg.get('maintenance_mode') or not cfg.get('config_available', True):return 'maintenance'
    m=core();data=await m.rpc('automation_next',{})
    if data.get('result')!='ok':return 'idle'
    b=data['business_id'];uid=data['owner_user_id']
    sync=await m.rpc('gmail_manage',{'p_user':uid,'p_business':b,'p_action':'sync'})
    if sync.get('result')!='ok':return 'sync_deferred'
    if str(sync.get('refresh_cipher') or '').startswith('imap1:'):
        if __package__: from . import standard_email
        else: import standard_email
        if not standard_email.automatic_enabled() or await m.rpc('standard_automation_approved',{'p_business':b,'p_generation':sync['generation']}) is not True:return 'provider_pilot'
    if str(sync.get('refresh_cipher') or '').startswith('ms1:') and os.getenv('ENABLE_MICROSOFT_AUTO_EMAIL','').lower()!='true':return 'provider_pilot' 
    await gmail.sync_data(b,sync)
    if not live_auto():return 'disabled'
    rows=await m.rpc('automation_candidates',{'p_business':b})
    for row in rows:
        if not live_auto():break
        try:await process(b,row['lead_id'])
        except (HTTPException,ValueError,KeyError,TypeError):
            # A claimed source is never automatically reclaimed; owner must review stalled work.
            continue
    if live_auto():await m.rpc('automation_plan_calls',{'p_business':b})
    return 'processed'
