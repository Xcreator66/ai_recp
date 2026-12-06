"""Gmail authorization and read sync for explicitly tracked lead threads."""
import base64, hashlib, os, secrets, re, logging, asyncio
from datetime import datetime, timezone
from email.utils import getaddresses
from urllib.parse import urlencode, urlparse
from uuid import UUID, uuid4
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse
from typing import Annotated

if __package__: from . import email_health, mail_content
else: import email_health, mail_content

router = APIRouter()
logger = logging.getLogger("uvicorn.error")

def callback_failure(reason, status=None):
    logger.warning("SAGI_GMAIL_CALLBACK reason=%s status=%s", reason, status if status is not None else "n/a")
    return page(False)
SCOPE = 'https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send'
TOKEN = 'https://oauth2.googleapis.com/token'
API = 'https://gmail.googleapis.com/gmail/v1/users/me'
ID = re.compile(r'^[A-Za-z0-9_-]{1,128}$')

def cfg():
    cid=os.getenv('GOOGLE_CLIENT_ID',''); secret=os.getenv('GOOGLE_CLIENT_SECRET',''); redirect=os.getenv('GOOGLE_REDIRECT_URI','')
    try: key=base64.urlsafe_b64decode(os.getenv('GMAIL_ENCRYPTION_KEY',''))
    except Exception: key=b''
    parsed=urlparse(redirect)
    if not cid or not secret or parsed.scheme!='https' or not parsed.netloc or parsed.path!='/oauth/gmail/callback' or parsed.query or parsed.fragment or len(key)!=32:
        raise HTTPException(503,'Gmail integration is not configured')
    return cid,secret,redirect,key

def seal(value,business,generation,purpose):
    nonce=os.urandom(12); aad=f'{business}:{generation}:{purpose}'.encode()
    return base64.urlsafe_b64encode(nonce+AESGCM(cfg()[3]).encrypt(nonce,value.encode(),aad)).decode()

def unseal(value,business,generation,purpose):
    try:
        raw=base64.urlsafe_b64decode(value); return AESGCM(cfg()[3]).decrypt(raw[:12],raw[12:],f'{business}:{generation}:{purpose}'.encode()).decode()
    except Exception: raise HTTPException(503,'Mailbox credentials unavailable') from None

def digest(value): return hashlib.sha256(value.encode()).hexdigest()
def no_cache(data): return JSONResponse(data,headers={'Cache-Control':'no-store'})
def page(ok,reason=None):
    msg='Authorization received. Return to the app, refresh and confirm the displayed mailbox.' if ok else 'Email connection was not completed. Return to the app and try again.'
    if not ok and reason in email_health.MESSAGES: msg+=' '+email_health.MESSAGES[reason]
    return HTMLResponse('<!doctype html><meta charset=utf-8><title>Email connection</title><p>'+msg+'</p>',status_code=200 if ok else 400,headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'"})

def core():
    # Supports both uvicorn main:app and package imports in tests.
    if __package__: from . import main
    else: import main
    return main

async def manage(business, auth, action, **extra):
    m=core(); uid=await m.user_id(auth)
    result=await m.rpc('gmail_manage',{'p_user':uid,'p_business':str(business),'p_action':action,**extra})
    code=result.get('result')
    if code!='ok': raise HTTPException({'forbidden':403,'rate_limited':429,'not_connected':409,'disconnect_first':409,'stale':409}.get(code,503),'Gmail operation unavailable')
    return result

async def google_json(method,url,**kwargs):
    try:
        async with httpx.AsyncClient(timeout=15,follow_redirects=False) as client:
            r=await client.request(method,url,**kwargs); r.raise_for_status(); data=r.json()
        if not isinstance(data,dict): raise ValueError()
        return data
    except httpx.HTTPStatusError as exc:
        operation='token' if url==TOKEN else ('profile' if url==API+'/profile' else 'gmail_api')
        raise email_health.response_failure(exc.response,'google',operation) from None
    except (httpx.HTTPError,ValueError): raise email_health.ProviderFailure('provider_unavailable') from None

@router.get('/workspaces/{business}/gmail')
async def status(business: UUID,authorization: Annotated[str|None,Header()]=None):
    return no_cache(await manage(business,authorization,'status'))

@router.post('/workspaces/{business}/gmail/start')
async def start(business: UUID,authorization: Annotated[str|None,Header()]=None):
    cid,_,redirect,_=cfg(); state=secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(64); gen=str(uuid4())
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    await manage(business,authorization,'start',p_state=digest(state),p_generation=gen,p_verifier=seal(verifier,str(business),gen,'pkce'))
    return no_cache({'authorization_url':'https://accounts.google.com/o/oauth2/v2/auth?'+urlencode({'client_id':cid,'redirect_uri':redirect,'response_type':'code','scope':SCOPE,'access_type':'offline','prompt':'consent select_account','state':state,'code_challenge':challenge,'code_challenge_method':'S256'})})

@router.get('/oauth/gmail/callback')
async def callback(state: str='',code: str='',error: str=''):
    if state.startswith('repair1.'):
        if __package__: from . import email_recovery
        else: import email_recovery
        return await email_recovery.callback('google',state,code,error)
    if not state or len(state)>128: return callback_failure('missing_or_invalid_state')
    stage='consume_state'
    try:
        m=core(); pending=await m.rpc('gmail_consume_state',{'p_state':digest(state)})
        if pending.get('result')!='ok': return callback_failure('state_expired_or_used')
        if error: return callback_failure('google_authorization_denied')
        if not code or len(code)>4096: return callback_failure('missing_or_invalid_code')
        stage='configuration'
        b,g=pending['business_id'],pending['generation']; cid,secret,redirect,_=cfg()
        stage='pkce_decryption'
        verifier=unseal(pending['verifier_cipher'],b,g,'pkce')
        stage='token_exchange'
        tokens=await google_json('POST',TOKEN,data={'client_id':cid,'client_secret':secret,'redirect_uri':redirect,'code':code,'code_verifier':verifier,'grant_type':'authorization_code'})
        if not set(SCOPE.split()).issubset(tokens.get('scope','').split()): return callback_failure('missing_gmail_scopes')
        if not tokens.get('refresh_token'): return callback_failure('missing_refresh_token')
        if not tokens.get('access_token'): return callback_failure('missing_access_token')
        stage='gmail_profile'
        profile=await google_json('GET',API+'/profile',headers={'Authorization':'Bearer '+tokens['access_token']})
        email=profile.get('emailAddress','').strip().lower()
        if not email or '@' not in email or len(email)>254: return callback_failure('invalid_mailbox_profile')
        stage='encrypt_refresh_token'
        encrypted=seal(tokens['refresh_token'],b,g,'refresh')
        stage='save_mailbox'
        result=await m.rpc('gmail_finish',{'p_business':b,'p_generation':g,'p_email':email,'p_refresh':encrypted})
        if result.get('result')=='ok':
            logger.info('SAGI_GMAIL_CALLBACK result=ok')
            return page(True)
        reason=result.get('result')
        return callback_failure(reason if reason in ('stale','mailbox_in_use') else 'save_mailbox_rejected')
    except email_health.ProviderFailure as exc:
        logger.warning("SAGI_EMAIL_CALLBACK provider=google stage=%s reason=%s",stage,exc.reason)
        return page(False,exc.reason)
    except HTTPException as exc: return callback_failure(stage,exc.status_code)
    except (KeyError,TypeError,ValueError): return callback_failure(stage)

@router.post('/workspaces/{business}/gmail/confirm/{generation}')
async def confirm(business: UUID,generation: UUID,authorization: Annotated[str|None,Header()]=None):
    return no_cache(await manage(business,authorization,'confirm',p_generation=str(generation)))

@router.delete('/workspaces/{business}/gmail')
async def disconnect(business: UUID,authorization: Annotated[str|None,Header()]=None):
    return no_cache(await manage(business,authorization,'disconnect'))

def plain_parts(payload):
    if payload.get('filename') or payload.get('mimeType')=='message/rfc822': return []
    if payload.get('mimeType')=='text/plain':
        raw=payload.get('body',{}).get('data','')
        if not raw or len(raw)>200000: return []
        try: return [base64.urlsafe_b64decode(raw+'='*(-len(raw)%4)).decode('utf-8',errors='replace')]
        except (ValueError,TypeError): return []
    out=[]
    for part in payload.get('parts',[])[:50]: out.extend(plain_parts(part))
    return out

def candidate(msg,tracked,mailbox):
    if msg.get('threadId')!=tracked['thread_id'] or not ID.fullmatch(msg.get('id','')): return None
    if set(msg.get('labelIds',[])) & {'SENT','DRAFT','SPAM','TRASH'}: return None
    headers={}
    for h in msg.get('payload',{}).get('headers',[]): headers.setdefault(h['name'].lower(),[]).append(h['value'])
    if mail_content.automated(headers,msg.get('payload',{}).get('mimeType','')): return None
    senders=getaddresses(headers.get('from',[])); expected=tracked['customer_email'].lower()
    if len(senders)!=1 or senders[0][1].lower()!=expected or expected==mailbox.lower(): return None
    try:
        received=datetime.fromtimestamp(int(msg['internalDate'])/1000,timezone.utc)
        if received<=datetime.fromisoformat(tracked['first_sent_at'].replace('Z','+00:00')): return None
    except (ValueError,KeyError,OverflowError,TypeError): return None
    if not (headers.get('in-reply-to') or headers.get('references')): return None
    body='\n'.join(plain_parts(msg.get('payload',{}))).replace('\x00','').strip()
    if not body: body='[Email requires manual review: plain-text content unavailable]'
    return {'p_message':msg['id'],'p_sender':expected,'p_body':body[:20000],'p_received':received.isoformat()}

async def complete_content(msg,headers):
    plain=[];html=[];attachments=[];count=0
    async def walk(p,depth=0):
        nonlocal count
        count+=1
        if count>50 or depth>8:raise ValueError('MIME structure too large')
        kind=p.get('mimeType','').lower();name=p.get('filename','');parts=p.get('parts',[])
        if kind.startswith('multipart/') and not name:
            if not parts:raise ValueError('Missing MIME parts')
            for child in parts:await walk(child,depth+1)
            return
        if parts or kind not in ('text/plain','text/html','text/csv','text/tab-separated-values','application/pdf','application/vnd.openxmlformats-officedocument.wordprocessingml.document'):raise ValueError('Unsupported MIME part')
        if name and not mail_content.supported_attachment(name,kind):raise ValueError('Unsupported attachment type')
        info=p.get('body',{});size=info.get('size');aid=info.get('attachmentId')
        if aid:
            if not isinstance(size,int) or not 0<=size<=mail_content.MAX_BYTES or not re.fullmatch(r'[A-Za-z0-9_=-]{1,2048}',aid):raise ValueError('Attachment size or ID unavailable')
            info=await google_json('GET',API+'/messages/'+msg['id']+'/attachments/'+aid,headers=headers)
        raw=mail_content.b64(info.get('data',''))
        if size is not None and size!=len(raw):raise ValueError('Incomplete attachment')
        if name:
            attachments.append(await asyncio.to_thread(mail_content.attachment,name,kind,raw))
        elif kind=='text/plain':plain.append(mail_content.decode(raw))
        elif kind=='text/html':html.append(mail_content.text_body(raw.decode('utf-8','strict'),kind))
        else:raise ValueError('Unnamed attachment')
    await walk(msg.get('payload',{}))
    return mail_content.combine('\n'.join(plain or html),attachments)

@router.post('/workspaces/{business}/gmail/sync')
async def sync(business: UUID,authorization: Annotated[str|None,Header()]=None):
    data=await manage(business,authorization,'sync')
    return no_cache(await sync_data(str(business),data))

async def sync_data(b,data):
    if str(data.get("refresh_cipher") or "").startswith("imap1:"):
        if __package__: from . import standard_email
        else: import standard_email
        return await standard_email.sync_data(b,data)
    if str(data.get("refresh_cipher") or "").startswith("ms1:"):
        if __package__: from . import universal_email
        else: import universal_email
        return await universal_email.sync_data(b,data)
    cid,secret,_,_=cfg(); g=data['generation']; m=core()
    token=await google_json('POST',TOKEN,data={'client_id':cid,'client_secret':secret,'refresh_token':unseal(data['refresh_cipher'],b,g,'refresh'),'grant_type':'refresh_token'})
    if not token.get('access_token'): raise HTTPException(502,'Google access unavailable')
    profile=await google_json('GET',API+'/profile',headers={'Authorization':'Bearer '+token['access_token']})
    if profile.get('emailAddress','').lower()!=data['email'].lower(): raise HTTPException(409,'Mailbox identity changed')
    accepted=0; checked=0
    for t in data['threads']:
        tid=t['thread_id'];started=datetime.now(timezone.utc).isoformat()
        if not ID.fullmatch(tid):raise HTTPException(503,'Invalid tracked thread')
        try:known=await mail_content.scope(m,b,g,tid)
        except ValueError:raise HTTPException(409,'Tracked receipts unavailable') from None
        headers={'Authorization':'Bearer '+token['access_token']}
        thread=await google_json('GET',API+'/threads/'+tid,headers=headers,params={'format':'full'})
        messages=thread.get('messages')
        if not isinstance(messages,list) or not messages or len(messages)>500:raise HTTPException(502,'Incomplete thread')
        sent_ids={h['value'].strip() for msg in messages if msg.get('threadId')==tid and msg.get('id') in known and 'SENT' in msg.get('labelIds',[]) for h in msg.get('payload',{}).get('headers',[]) if h['name'].lower()=='message-id'}
        visible={msg.get('id') for msg in messages if msg.get('threadId')==tid and 'SENT' in msg.get('labelIds',[])}
        review=not known.issubset(visible) or not sent_ids
        for msg in messages:
            if msg.get('threadId')==tid and msg.get('id') in known and 'SENT' in msg.get('labelIds',[]):continue
            try:
                recent=datetime.fromtimestamp(int(msg['internalDate'])/1000,timezone.utc)>datetime.fromisoformat(t['first_sent_at'].replace('Z','+00:00'))
            except (KeyError,ValueError,TypeError,OverflowError):review=True;continue
            if msg.get('threadId')!=tid:review=True;continue
            if msg.get('id') in known and 'SENT' in msg.get('labelIds',[]):continue
            if not recent:continue
            record=candidate(msg,t,data['email'])
            if not record:review=True;continue
            refs={ref for h in msg.get('payload',{}).get('headers',[]) if h['name'].lower() in ('references','in-reply-to') for ref in re.findall(r'<[^<>\s]+>',h['value'])}
            try:
                if not refs.intersection(sent_ids):raise ValueError('Reference unavailable')
                hh={};[hh.setdefault(x['name'].lower(),[]).append(x['value']) for x in msg.get('payload',{}).get('headers',[])]
                if data['email'].lower() not in [a.lower() for _,a in getaddresses(hh.get('to',[])+hh.get('cc',[]))]:raise ValueError('Recipient mismatch')
                if hh.get('reply-to') and [a.lower() for _,a in getaddresses(hh['reply-to'])]!=[t['customer_email'].lower()]:raise ValueError('Reply-To mismatch')
                record['p_body']=await complete_content(msg,headers)
            except (ValueError,TypeError,KeyError,UnicodeError,HTTPException):
                record['p_body']=mail_content.REVIEW+record['p_body'][:10000];review=True
            result=await m.rpc('gmail_record_reply',{'p_business':b,'p_generation':g,'p_thread':tid,**record})
            if result.get('result') not in ('accepted','duplicate','ignored'):raise HTTPException(409,'Connection changed')
            accepted+=int(result.get('result')=='accepted')
        try:
            if review:await mail_content.hold(m,b,g,tid);continue
            await mail_content.mark(m,b,g,tid,started);checked+=1
        except ValueError:raise HTTPException(409,'Mailbox scan changed') from None
    return {'checked':checked,'accepted':accepted,'external_actions':False}

async def reconcile_sent(headers,payload):
    """Positive sent-item evidence only. Never send or retry a delivery here."""
    from email.parser import BytesParser
    from email import policy
    try:
        raw=mail_content.b64(payload['raw']);original=BytesParser(policy=policy.default).parsebytes(raw)
        mid=str(original.get('Message-ID',''))
        if not re.fullmatch(r'<[0-9a-f-]{36}@receptionist\.engineerdesk\.co>',mid):return {}
        page=await google_json('GET',API+'/messages',headers=headers,params={'q':'in:sent rfc822msgid:'+mid,'maxResults':2})
        rows=page.get('messages',[])
        if len(rows)!=1 or page.get('nextPageToken') or not ID.fullmatch(rows[0].get('id','')):return {}
        found=await google_json('GET',API+'/messages/'+rows[0]['id'],headers=headers,params={'format':'raw'})
        if found.get('id')!=rows[0]['id'] or 'SENT' not in found.get('labelIds',[]) or not ID.fullmatch(found.get('threadId','')) or (payload.get('threadId') and payload['threadId']!=found['threadId']):return {}
        copy=BytesParser(policy=policy.default).parsebytes(mail_content.b64(found['raw']))
        for field in ('Message-ID','From','To','Cc','Bcc','Subject','In-Reply-To','References'):
            if original.get_all(field,[])!=copy.get_all(field,[]):return {}
        if mail_content.mime_text(original).strip()!=mail_content.mime_text(copy).strip():return {}
        return {'id':found['id'],'threadId':found['threadId']}
    except (HTTPException,ValueError,KeyError,TypeError,UnicodeError):return {}

async def send_with_reconciliation(headers,payload):
    try:
        result=await google_json('POST',API+'/messages/send',headers=headers,json=payload)
        if ID.fullmatch(result.get('id','')) and ID.fullmatch(result.get('threadId','')):return result
    except HTTPException:pass
    return await reconcile_sent(headers,payload)
