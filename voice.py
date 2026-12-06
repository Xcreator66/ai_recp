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
    res = await m.rpc('voice_manage',{'p_user':uid,'p_business':str(b),'p_action':action,**kwargs})
    if not isinstance(res, dict) or res.get('result') != 'ok':
        code = res.get('result') if isinstance(res, dict) else 'error'
        if code == 'forbidden':
            raise HTTPException(403, 'Owner access is required to manage voice settings.')
        raise HTTPException(409, 'Voice settings could not be updated. Check calling hours or phone format and try again.')
    return res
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

INFO_CUE = re.compile(r'(price|cost|quote|rate|brochure|spec|detail|catalog|catalogue|send|email|whatsapp|minimum\s+order|moq|\?)', re.I)
CALLBACK_CUE = re.compile(r'(?:\b(?:call(?:\s+me)?\s*back|callback|call\s+(?:me\s+)?later|call\s+tomorrow|ring\s+me)\b.*?(\d+)\s*(?:min|minute|minutes)?|\b(?:call(?:\s+me)?\s*back|callback|call\s+(?:me\s+)?later|call\s+tomorrow|ring\s+me)\b)', re.I)


def classify_structured_outcome(outcome: str, turns: list[dict], answered: int = 0) -> tuple[str, str | None, int | None]:
    """Map raw voice outcome + customer turns to structured engagement outcome & requirements."""
    customer_utterances = [
        str(t.get('text', '')).strip()
        for t in (turns or [])
        if isinstance(t, dict) and t.get('speaker') == 'customer' and t.get('text')
    ]
    req_summary = '; '.join(customer_utterances[-5:])[:500] or None
    joined = ' '.join(customer_utterances)
    if outcome == 'stop_requested':
        return 'opted_out', req_summary, None
    if outcome == 'declined':
        return 'refused', req_summary, None
    if outcome == 'needs_you':
        return 'human_assistance_required', req_summary, None
    if outcome in ('unavailable', 'interrupted', 'error'):
        return 'uncertain', req_summary, None
    if outcome == 'completed':
        cb_match = CALLBACK_CUE.search(joined)
        if cb_match:
            mins = int(cb_match.group(1)) if cb_match.group(1) and 5 <= int(cb_match.group(1)) <= 1440 else 60
            return 'callback_requested', req_summary, mins
        if INFO_CUE.search(joined) or answered > 0:
            return 'information_requested', req_summary, None
        return 'completed', req_summary, None
    return 'uncertain', req_summary, None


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
    structured_outcome, captured_requirements, cb_delay = classify_structured_outcome(outcome, turns, answered)
    return {'outcome':outcome,'structured_outcome':structured_outcome,'captured_requirements':captured_requirements,'callback_delay_minutes':cb_delay,'transcript':turns,'summary':{'questions_answered':answered,'outcome':outcome,'structured_outcome':structured_outcome,'captured_requirements':captured_requirements,'needs_owner':outcome=='needs_you','stop_requested':outcome=='stop_requested'}}
