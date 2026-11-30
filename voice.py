"""Knowledge-grounded voice responses and owner call controls."""
import os, re
from typing import Annotated, Literal
from uuid import UUID, uuid5, NAMESPACE_URL
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictInt, model_validator
if __package__:
    from . import gmail, email_engine as email, automation
else:
    import gmail, email_engine as email, automation
router=APIRouter()
Lang=Literal['en','hi','pa']
SCRIPTS={
 'en':('Hello, I am the automated business receptionist, following up on your enquiry. Is now a good time to talk?','I will ask the business owner to help with that. Thank you.','Understood. I will not continue this call.','Thank you for your time.'),
 'hi':('नमस्ते, मैं व्यवसाय का स्वचालित रिसेप्शनिस्ट हूँ। आपकी पूछताछ के बारे में बात कर रहा हूँ। क्या अभी बात करना ठीक है?','मैं व्यवसाय के मालिक से आपकी सहायता करने को कहूँगा। धन्यवाद।','ठीक है। मैं यह कॉल आगे नहीं बढ़ाऊँगा।','आपके समय के लिए धन्यवाद।'),
 'pa':('ਸਤ ਸ੍ਰੀ ਅਕਾਲ, ਮੈਂ ਕਾਰੋਬਾਰ ਦਾ ਆਟੋਮੈਟਿਕ ਰਿਸੈਪਸ਼ਨਿਸਟ ਹਾਂ। ਤੁਹਾਡੀ ਪੁੱਛਗਿੱਛ ਬਾਰੇ ਗੱਲ ਕਰ ਰਿਹਾ ਹਾਂ। ਕੀ ਹੁਣ ਗੱਲ ਕਰ ਸਕਦੇ ਹਾਂ?','ਮੈਂ ਕਾਰੋਬਾਰ ਦੇ ਮਾਲਕ ਨੂੰ ਤੁਹਾਡੀ ਮਦਦ ਕਰਨ ਲਈ ਕਹਾਂਗਾ। ਧੰਨਵਾਦ।','ਠੀਕ ਹੈ। ਮੈਂ ਇਹ ਕਾਲ ਅੱਗੇ ਨਹੀਂ ਵਧਾਵਾਂਗਾ।','ਤੁਹਾਡੇ ਸਮੇਂ ਲਈ ਧੰਨਵਾਦ।')}
STOP=re.compile(r'\b(?:stop|unsubscribe|do not call|don.t call|not interested|no more calls|no thanks|not now|busy)\b|मत (?:करो|करें)|कॉल बंद|फोन मत|ਫੋਨ ਨਾ|ਕਾਲ ਨਾ|ਬੰਦ ਕਰੋ|ਹੁਣ ਨਹੀਂ',re.I)
class Settings(BaseModel):
    model_config=ConfigDict(extra='forbid')
    language:Lang='en'
    start_hour:StrictInt=Field(10,ge=9,le=19)
    end_hour:StrictInt=Field(18,ge=10,le=20)
    @model_validator(mode='after')
    def hours(self):
        if self.start_hour>=self.end_hour: raise ValueError('Start must precede end')
        return self
class Block(BaseModel):
    model_config=ConfigDict(extra='forbid')
    phone:str=Field(min_length=10,max_length=32,pattern=r'^\+?[0-9 ()-]+$')
class Conversation(BaseModel):
    model_config=ConfigDict(extra='forbid')
    language:Lang='en'
    customer_available:Literal[True,False]
    questions:list[Annotated[str,Field(min_length=1,max_length=500)]]=Field(default_factory=list,max_length=5)

async def manage(b,action,auth,**kwargs):
    m=gmail.core(); uid=await m.user_id(auth)
    result=email.check_result(await m.rpc('voice_manage',{'p_user':uid,'p_business':str(b),'p_action':action,**kwargs}))
    return result
@router.get('/workspaces/{business}/voice')
async def status(business:UUID,authorization:Annotated[str|None,Header()]=None):
    return gmail.no_cache({**await manage(business,'status',authorization)})
@router.put('/workspaces/{business}/voice')
async def settings(business:UUID,data:Settings,authorization:Annotated[str|None,Header()]=None):
    return gmail.no_cache({**await manage(business,'settings',authorization,**{'p_'+k:v for k,v in data.model_dump().items()})})
@router.post('/workspaces/{business}/voice/block')
async def block(business:UUID,data:Block,authorization:Annotated[str|None,Header()]=None):
    return gmail.no_cache(await manage(business,'block',authorization,p_phone=data.phone))
@router.post('/workspaces/{business}/calls/{call}/cancel')
async def cancel(business:UUID,call:UUID,authorization:Annotated[str|None,Header()]=None):
    return gmail.no_cache(await manage(business,'cancel',authorization,p_call=str(call)))
@router.get('/workspaces/{business}/calls/{call}/eligibility')
async def eligibility(business:UUID,call:UUID,authorization:Annotated[str|None,Header()]=None):
    m=gmail.core();uid=await m.user_id(authorization)
    return gmail.no_cache(email.check_result(await m.rpc('voice_check',{'p_user':uid,'p_business':str(business),'p_call':str(call)})))

async def conversation(data:Conversation,knowledge,metering=None,context=None,history=None):
    """Knowledge-grounded response selection; transport owns consent and persistence."""
    intro,hand,stop,end=SCRIPTS[data.language]
    turns=[{'speaker':'assistant','text':intro}];outcome='completed';answered=0
    if not data.customer_available:
        turns.append({'speaker':'assistant','text':stop});outcome='unavailable'
    else:
        for q in data.questions:
            turns.append({'speaker':'customer','text':q})
            if STOP.search(q):
                turns.append({'speaker':'assistant','text':stop});outcome='stop_requested';break
            if automation.STOP.search(q):
                turns.append({'speaker':'assistant','text':hand});outcome='needs_you';break
            prior=context or {}; lead=prior.get('lead') or {}
            previous=[{'direction':m['direction'],'body':m['body']} for m in prior.get('messages',[]) if m.get('direction') in ('incoming','outgoing') and isinstance(m.get('body'),str)]
            spoken=[{'direction':'incoming' if t['speaker']=='customer' else 'outgoing','body':t['text']} for t in (history or [])+turns[:-1]]
            ctx={'lead':{'subject':lead.get('subject','Customer voice enquiry'),'enquiry':q},'knowledge':knowledge,'messages':([{'direction':'incoming','body':lead['enquiry']}] if lead.get('enquiry') else [])+previous+spoken}
            ctx['messages']=ctx['messages'][-10:]
            if metering:
                # Stable per-call/turn reservation; billing and attempt tracking use
                # the same source, but the reservation RPC requires a UUID.
                source=metering[1]+':'+str(answered)
                ctx['_billing']=(metering[0],source)
                ctx['_usage_guard']=(metering[0],str(uuid5(NAMESPACE_URL, 'sagi:voice-ai:'+str(metering[0])+':'+source)))
            try: selected=await email.select_evidence(ctx)
            except (HTTPException,ValueError,KeyError,TypeError): selected={'status':'handover'}
            # Revalidate exact quotes locally; no generated claims or translated facts.
            facts={x['section']:x['content'] for x in knowledge};evidence=selected.get('evidence',[])
            if selected.get('status')!='review' or not evidence or any(not x.get('quote') or x['section'] not in facts or x['quote'] not in facts[x['section']] for x in evidence):
                turns.append({'speaker':'assistant','text':hand});outcome='needs_you';break
            turns.append({'speaker':'assistant','text':'\n'.join(x['quote'] for x in evidence)});answered+=1
        else: turns.append({'speaker':'assistant','text':end})
    return {'outcome':outcome,'transcript':turns,'summary':{'questions_answered':answered,'outcome':outcome,'needs_owner':outcome=='needs_you','stop_requested':outcome=='stop_requested'}}
