"""Gmail authorization and read sync for explicitly tracked lead threads."""
import base64, hashlib, os, secrets, re, logging
from datetime import datetime, timezone
from email.utils import getaddresses
from urllib.parse import urlencode, urlparse
from uuid import UUID, uuid4
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse
from typing import Annotated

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
def page(ok):
    msg='Authorization received. Return to the app, refresh and confirm the displayed mailbox.' if ok else 'Gmail connection was not completed. Return to the app and try again.'
    return HTMLResponse('<!doctype html><meta charset=utf-8><title>Gmail connection</title><p>'+msg+'</p>',status_code=200 if ok else 400,headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'"})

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
        # Never log the request URL, response body, headers or credentials.
        operation='token' if url==TOKEN else ('profile' if url==API+'/profile' else 'gmail_api')
        reason='unknown'
        try:
            payload=exc.response.json()
            code=payload.get('error') if isinstance(payload,dict) else None
            if isinstance(code,str) and code in ('invalid_client','invalid_grant','invalid_request','unauthorized_client','unsupported_grant_type','invalid_scope','access_denied'):
                reason=code
        except (ValueError,TypeError): pass
        logger.warning('SAGI_GMAIL_GOOGLE operation=%s status=%s reason=%s',operation,exc.response.status_code,reason)
        raise HTTPException(502,'Google request failed; check connection or reconnect') from None
    except (httpx.HTTPError,ValueError): raise HTTPException(502,'Google request failed; check connection or reconnect') from None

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
    if any(v.lower().strip()!='no' for v in headers.get('auto-submitted',[])) or any(v.lower().strip() in {'bulk','junk','list','auto_reply'} for v in headers.get('precedence',[])) or 'list-id' in headers or 'x-auto-response-suppress' in headers: return None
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

@router.post('/workspaces/{business}/gmail/sync')
async def sync(business: UUID,authorization: Annotated[str|None,Header()]=None):
    data=await manage(business,authorization,'sync')
    return no_cache(await sync_data(str(business),data))

async def sync_data(b,data):
    cid,secret,_,_=cfg(); g=data['generation']; m=core()
    token=await google_json('POST',TOKEN,data={'client_id':cid,'client_secret':secret,'refresh_token':unseal(data['refresh_cipher'],b,g,'refresh'),'grant_type':'refresh_token'})
    if not token.get('access_token'): raise HTTPException(502,'Google access unavailable')
    profile=await google_json('GET',API+'/profile',headers={'Authorization':'Bearer '+token['access_token']})
    if profile.get('emailAddress','').lower()!=data['email'].lower(): raise HTTPException(409,'Mailbox identity changed')
    accepted=0; checked=0
    for t in data['threads']:
        if not ID.fullmatch(t['thread_id']): raise HTTPException(503,'Invalid tracked thread')
        thread=await google_json('GET',API+'/threads/'+t['thread_id'],headers={'Authorization':'Bearer '+token['access_token']},params={'format':'full'})
        messages=thread.get('messages',[])
        sent_ids={h['value'].strip() for msg in messages if msg.get('threadId')==t['thread_id'] and 'SENT' in msg.get('labelIds',[]) for h in msg.get('payload',{}).get('headers',[]) if h['name'].lower()=='message-id'}
        for msg in messages:
            record=candidate(msg,t,data['email'])
            if record:
                refs={ref for h in msg.get('payload',{}).get('headers',[]) if h['name'].lower() in ('references','in-reply-to') for ref in re.findall(r'<[^<>\s]+>',h['value'])}
                if not refs.intersection(sent_ids):
                    record['p_body']='[Email requires manual review: reply reference unavailable] '+record['p_body'][:19000]
            if record:
                result=await m.rpc('gmail_record_reply',{'p_business':b,'p_generation':g,'p_thread':t['thread_id'],**record})
                if result.get('result')=='stale': raise HTTPException(409,'Connection changed')
                accepted+=int(result.get('result')=='accepted')
        await m.rpc('gmail_mark_checked',{'p_business':b,'p_generation':g,'p_thread':t['thread_id']}); checked+=1
    return {'checked':checked,'accepted':accepted,'external_actions':False}
