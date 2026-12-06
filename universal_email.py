"""Provider discovery and Microsoft delegated OAuth, using the existing mailbox lifecycle.
Legacy gmail_* SQL names are internal compatibility identifiers, not provider claims.
"""
import os, re, base64, hashlib, secrets, logging, asyncio
from datetime import datetime,timezone
from urllib.parse import urlencode, urlparse, quote
from uuid import UUID, uuid4
from typing import Annotated
import httpx
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, EmailStr, Field
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
if __package__: from . import gmail,mail_content
else: import gmail;import mail_content
email_health=gmail.email_health
router=APIRouter()
log=logging.getLogger('uvicorn.error')
PREFIX='ms1:'
AUTH='https://login.microsoftonline.com/common/oauth2/v2.0/authorize'
TOKEN='https://login.microsoftonline.com/common/oauth2/v2.0/token'
GRAPH='https://graph.microsoft.com/v1.0/me'
SCOPES='offline_access User.Read Mail.ReadWrite Mail.Send'
SELECT='id,conversationId,internetMessageId,internetMessageHeaders,from,sender,toRecipients,replyTo,subject,body,receivedDateTime,sentDateTime,isDraft,parentFolderId,hasAttachments'
ID=re.compile(r'^[A-Za-z0-9_+\-/=]{1,512}$')

def cfg():
    cid=os.getenv('MICROSOFT_CLIENT_ID',''); secret=os.getenv('MICROSOFT_CLIENT_SECRET',''); redirect=os.getenv('MICROSOFT_REDIRECT_URI','')
    try: key=base64.urlsafe_b64decode(os.getenv('GMAIL_ENCRYPTION_KEY',''))
    except Exception: key=b''
    u=urlparse(redirect)
    if os.getenv('ENABLE_MICROSOFT_EMAIL','').lower()!='true' or not cid or not secret or u.scheme!='https' or not u.netloc or u.path!='/oauth/microsoft/callback' or u.query or u.fragment or u.username or len(key)!=32:
        raise HTTPException(503,'Email provider is not configured')
    return cid,secret,redirect,key

def seal(value,b,g,purpose):
    n=os.urandom(12); return PREFIX+base64.urlsafe_b64encode(n+AESGCM(cfg()[3]).encrypt(n,value.encode(),f'microsoft:{b}:{g}:{purpose}'.encode())).decode()
def unseal(value,b,g,purpose):
    try:
        if not value.startswith(PREFIX): raise ValueError()
        raw=base64.urlsafe_b64decode(value[len(PREFIX):]); return AESGCM(cfg()[3]).decrypt(raw[:12],raw[12:],f'microsoft:{b}:{g}:{purpose}'.encode()).decode()
    except Exception: raise HTTPException(503,'Email credentials unavailable') from None

def is_microsoft(data): return str(data.get('refresh_cipher') or '').startswith(PREFIX)
def ident(value):
    if not isinstance(value,str) or not ID.fullmatch(value): raise ValueError('Invalid provider identifier')
    return quote(value,safe='')

def direct_provider(email):
    domain=email.rsplit('@',1)[-1].lower().rstrip('.')
    if domain in {'gmail.com','googlemail.com'}: return 'google'
    if domain in {'outlook.com','hotmail.com','live.com','msn.com'}: return 'microsoft'
    return None

async def discover(email):
    direct=direct_provider(email)
    if direct: return direct
    domain=email.rsplit('@',1)[-1].lower().rstrip('.')
    try:
        import dns.asyncresolver
        mx=await dns.asyncresolver.resolve(domain,'MX',lifetime=3,search=False)
        hosts=[str(x.exchange).lower().rstrip('.') for x in mx]
        matches=set()
        for h in hosts:
            if h=='smtp.google.com' or h.endswith('.google.com') or h.endswith('.googlemail.com'): matches.add('google')
            if h.endswith('.mail.protection.outlook.com'): matches.add('microsoft')
            if h in ('mx1.hostinger.com','mx2.hostinger.com'):matches.add('hostinger')
            if h in ('mx1.titan.email','mx2.titan.email'):matches.add('titan')
            if h in ('mx.zoho.com','mx2.zoho.com','mx3.zoho.com'):matches.add('zoho')
            if h in ('mx.zoho.in','mx2.zoho.in','mx3.zoho.in'):matches.add('zoho-india')
        if len(matches)==1:return matches.pop()
    except Exception: pass # DNS failure or mail gateway: explicit user choice instead
    return None

class Connect(BaseModel):
    email: EmailStr=Field(max_length=254)
    provider: str|None=Field(default=None,pattern='^(google|microsoft)$')

@router.get('/workspaces/{business}/email')
async def status(business:UUID,authorization:Annotated[str|None,Header()]=None): return await gmail.status(business,authorization)
@router.post('/workspaces/{business}/email/start')
async def start(business:UUID,body:Connect,authorization:Annotated[str|None,Header()]=None):
    await gmail.manage(business,authorization,'status')
    provider=body.provider or await discover(str(body.email))
    if provider not in (None,'google','microsoft'):
        if os.getenv('ENABLE_STANDARD_EMAIL','').lower()=='true':return gmail.no_cache({'needs_password':True,'profile':provider})
        provider=None
    if provider is None:
        supported=['google','microsoft']
        if os.getenv('ENABLE_STANDARD_EMAIL','').lower()=='true':
            supported.append('standard')
            domain=str(body.email).rsplit('@',1)[-1].lower()
            preset='yahoo' if domain in ('yahoo.com','yahoo.co.in','ymail.com','rocketmail.com') else 'zoho' if domain in ('zoho.com','zohomail.com') else None
            if preset:return gmail.no_cache({'needs_password':True,'profile':preset})
        return gmail.no_cache({'needs_provider':True,'supported':supported})
    if provider=='google': return await gmail.start(business,authorization)
    cid,_,redirect,_=cfg(); state=secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(64); gen=str(uuid4())
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    await gmail.manage(business,authorization,'start',p_state=gmail.digest(state),p_generation=gen,p_verifier=seal(verifier,str(business),gen,'pkce'))
    return gmail.no_cache({'authorization_url':AUTH+'?'+urlencode({'client_id':cid,'redirect_uri':redirect,'response_type':'code','scope':SCOPES,'state':state,'code_challenge':challenge,'code_challenge_method':'S256','prompt':'select_account','login_hint':str(body.email)})})
@router.post('/workspaces/{business}/email/confirm/{generation}')
async def confirm(business:UUID,generation:UUID,authorization:Annotated[str|None,Header()]=None): return await gmail.confirm(business,generation,authorization)
@router.delete('/workspaces/{business}/email')
async def disconnect(business:UUID,authorization:Annotated[str|None,Header()]=None):return await gmail.disconnect(business,authorization)
@router.post('/workspaces/{business}/email/sync')
async def sync(business:UUID,authorization:Annotated[str|None,Header()]=None):return await gmail.sync(business,authorization)

@router.post('/workspaces/{business}/email/health')
async def health(business:UUID,authorization:Annotated[str|None,Header()]=None):
    m=gmail.core();uid=await m.user_id(authorization);b=str(business)
    data=await m.rpc('email_health_claim',{'p_user':uid,'p_business':b})
    code=data.get('result')
    if code!='ok':raise HTTPException({'forbidden':403,'not_connected':409,'rate_limited':429}.get(code,503),'Email health check unavailable')
    g=data['generation']
    try:
        if str(data.get('refresh_cipher') or '').startswith('imap1:'):
            if __package__: from . import standard_email
            else: import standard_email
            await standard_email.health(b,data)
        elif is_microsoft(data):
            await access(b,data)
        else:
            cid,secret,_,_=gmail.cfg()
            token=await gmail.google_json('POST',gmail.TOKEN,data={'client_id':cid,'client_secret':secret,'refresh_token':gmail.unseal(data['refresh_cipher'],b,g,'refresh'),'grant_type':'refresh_token'})
            if not token.get('access_token'):raise email_health.ProviderFailure('reauthorization_required')
            if 'scope' in token and not set(gmail.SCOPE.split()).issubset(token['scope'].split()):raise email_health.ProviderFailure('permission_required')
            p=await gmail.google_json('GET',gmail.API+'/profile',headers={'Authorization':'Bearer '+token['access_token']})
            if p.get('emailAddress','').lower()!=data['email'].lower():raise email_health.ProviderFailure('mailbox_mismatch')
        check=email_health.result('healthy')
    except email_health.ProviderFailure as exc:
        check=email_health.result('attention',exc.reason)
    except HTTPException as exc:
        check=email_health.result('attention','connection_changed' if exc.status_code==409 else 'provider_configuration' if exc.status_code==503 else 'unknown')
    except (KeyError,TypeError,ValueError):
        check=email_health.result('attention','unknown')
    # Recheck owner and generation before disclosing status; no tokens leave server.
    current=await gmail.manage(business,authorization,'status')
    if current.get('generation')!=g or not current.get('confirmed'):raise HTTPException(409,'Email connection changed')
    return gmail.no_cache(check)

async def request(method,url,**kwargs):
    # All URLs are fixed Microsoft endpoints or validated Graph pagination links.
    try:
        async with httpx.AsyncClient(timeout=20,follow_redirects=False) as client:
            r=await client.request(method,url,**kwargs);r.raise_for_status()
            if r.status_code in (202,204) and not r.content:return {}
            result=r.json()
            if not isinstance(result,dict):raise ValueError()
            return result
    except httpx.HTTPStatusError as exc:
        raise email_health.response_failure(exc.response,'microsoft','token' if url==TOKEN else 'graph') from None
    except (httpx.HTTPError,ValueError):raise email_health.ProviderFailure('provider_unavailable') from None

def headers(token):return {'Authorization':'Bearer '+token,'Prefer':'IdType="ImmutableId", outlook.body-content-type="text"'}
async def profile(h):
    p=await request('GET',GRAPH,headers=h,params={'$select':'mail,userPrincipalName'})
    email=(p.get('mail') or p.get('userPrincipalName') or '').strip().lower()
    if '@' not in email or len(email)>254:raise ValueError('Mailbox identity unavailable')
    # Verify actual mailbox access, not just directory profile access.
    await request('GET',GRAPH+'/mailFolders/inbox',headers=h,params={'$select':'id'})
    return email

def scopes_ok(tokens):return {'mail.readwrite','mail.send','user.read'}.issubset({s.lower().rsplit('/',1)[-1] for s in tokens.get('scope','').split()})

@router.get('/oauth/microsoft/callback')
async def callback(state:str='',code:str='',error:str=''):
    if state.startswith('repair1.'):
        if __package__: from . import email_recovery
        else: import email_recovery
        return await email_recovery.callback('microsoft',state,code,error)
    stage='state'
    try:
        if not state or len(state)>128:return gmail.page(False)
        m=gmail.core(); p=await m.rpc('gmail_consume_state',{'p_state':gmail.digest(state)})
        if p.get('result')!='ok' or error or not code or len(code)>4096:return gmail.page(False)
        b,g=p['business_id'],p['generation']; cid,secret,redirect,_=cfg();stage='token'
        t=await request('POST',TOKEN,data={'client_id':cid,'client_secret':secret,'redirect_uri':redirect,'code':code,'code_verifier':unseal(p['verifier_cipher'],b,g,'pkce'),'grant_type':'authorization_code','scope':SCOPES})
        if not scopes_ok(t) or not t.get('refresh_token') or not t.get('access_token'):raise ValueError('Missing permissions')
        stage='profile'; email=await profile(headers(t['access_token']));stage='save'
        r=await m.rpc('gmail_finish',{'p_business':b,'p_generation':g,'p_email':email,'p_refresh':seal(t['refresh_token'],b,g,'refresh')})
        return gmail.page(r.get('result')=='ok')
    except email_health.ProviderFailure as exc:
        log.warning('SAGI_EMAIL_CALLBACK provider=microsoft stage=%s reason=%s',stage,exc.reason);return gmail.page(False,exc.reason)
    except (HTTPException,ValueError,KeyError,TypeError):
        log.warning('SAGI_EMAIL_MICROSOFT callback stage=%s',stage);return gmail.page(False)

async def access(b,data):
    cid,secret,_,_=cfg();g=data['generation'];old=data['refresh_cipher']
    t=await request('POST',TOKEN,data={'client_id':cid,'client_secret':secret,'refresh_token':unseal(old,b,g,'refresh'),'grant_type':'refresh_token','scope':SCOPES})
    if not t.get('access_token') or not scopes_ok(t):raise HTTPException(502,'Email access unavailable')
    if t.get('refresh_token'):
        r=await gmail.core().rpc('email_rotate_refresh',{'p_business':b,'p_generation':g,'p_old':old,'p_new':seal(t['refresh_token'],b,g,'refresh')})
        if r.get('result')!='ok':raise HTTPException(409,'Email connection changed; refresh again')
    h=headers(t['access_token'])
    if await profile(h)!=data['email'].lower():raise HTTPException(409,'Mailbox identity changed')
    return h

async def conversation(h,thread):
    ident(thread);url=GRAPH+'/messages';params={'$filter':"conversationId eq '"+thread+"'",'$select':SELECT,'$top':'50'};rows=[]
    for _ in range(10):
        page=await request('GET',url,headers=h,params=params);params=None
        if not isinstance(page.get('value'),list):raise ValueError('Incomplete conversation')
        rows.extend(page['value']);url=page.get('@odata.nextLink')
        if not url:return rows
        u=urlparse(url)
        if u.scheme!='https' or u.netloc!='graph.microsoft.com' or u.path!='/v1.0/me/messages' or u.fragment:raise ValueError('Invalid pagination')
    raise ValueError('Conversation too large for safe sync')

def addr(obj):return (obj.get('emailAddress',{}).get('address') or '').lower()
def hdrs(msg):
    out={}
    for h in msg.get('internetMessageHeaders',[]):out.setdefault(h['name'].lower(),[]).append(h['value'])
    return out

def candidate(msg,t,mailbox,sent_ids,excluded):
    if msg.get('conversationId')!=t['thread_id'] or msg.get('isDraft') is not False or msg.get('parentFolderId') in excluded:return None
    expected=t['customer_email'].lower()
    if not expected or expected==mailbox.lower() or addr(msg.get('from') or {})!=expected or addr(msg.get('sender') or {})!=expected:return None
    if mailbox.lower() not in [addr(x) for x in msg.get('toRecipients',[])]:
        raise ValueError('Mailbox recipient alias needs review')
    ident(msg['id']);dt=datetime.fromisoformat(msg['receivedDateTime'].replace('Z','+00:00'))
    if dt<=datetime.fromisoformat(t['first_sent_at'].replace('Z','+00:00')):return None
    h=hdrs(msg)
    if mail_content.automated(h):return None
    refs={x for v in h.get('references',[])+h.get('in-reply-to',[]) for x in re.findall(r'<[^<>\s]+>',v)}
    body=msg.get('body') or {}; text=(body.get('content') or '').replace('\x00','').strip() if body.get('contentType','').lower()=='text' else ''
    if not text or not refs.intersection(sent_ids):text='[Email requires manual review: reply reference or plain text unavailable] '+text[:19000]
    return {'p_message':msg['id'],'p_sender':expected,'p_body':text[:20000],'p_received':dt.isoformat()}

async def complete_content(msg,h):
    body=msg.get('body') or {};kind={'text':'text/plain','html':'text/html'}.get(body.get('contentType','').lower())
    if not kind:raise ValueError('Unknown body type')
    text=mail_content.text_body(body.get('content',''),kind);parts=[]
    # HTML inline assets may be present even when hasAttachments is false.
    # Enumerate all attachment metadata: inline files may be absent from hasAttachments.
    url=GRAPH+'/messages/'+ident(msg['id'])+'/attachments'
    page=await request('GET',url,headers=h,params={'$select':'id,name,contentType,size,isInline','$top':'6'})
    rows=page.get('value')
    if not isinstance(rows,list) or len(rows)>5 or page.get('@odata.nextLink'):raise ValueError('Incomplete attachments')
    for a in rows:
        if not isinstance(a.get('size'),int) or not 0<=a['size']<=mail_content.MAX_BYTES:raise ValueError('Attachment size unavailable')
        if not mail_content.supported_attachment(a.get('name'),a.get('contentType','')):raise ValueError('Unsupported attachment type')
        file=await request('GET',url+'/'+ident(a['id']),headers=h)
        if file.get('@odata.type')!='#microsoft.graph.fileAttachment' or file.get('id')!=a['id']:raise ValueError('Unsupported attachment type')
        raw=mail_content.b64(file.get('contentBytes',''))
        if len(raw)!=a['size']:raise ValueError('Attachment incomplete')
        parts.append(await asyncio.to_thread(mail_content.attachment,a.get('name'),a.get('contentType',''),raw))
    return mail_content.combine(text,parts)

async def sync_data(b,data):
    h=await access(b,data);m=gmail.core();g=data['generation'];accepted=checked=0
    excluded=set()
    for folder in ('junkemail','deleteditems','drafts','sentitems'):
        p=await request('GET',GRAPH+'/mailFolders/'+folder,headers=h,params={'$select':'id'});excluded.add(p['id'])
    for t in data['threads']:
        tid=t['thread_id'];started=datetime.now(timezone.utc).isoformat()
        try:known=await mail_content.scope(m,b,g,tid)
        except ValueError:raise HTTPException(409,'Tracked receipts unavailable') from None
        rows=await conversation(h,tid)
        visible={x.get('id') for x in rows if x.get('conversationId')==tid and x.get('isDraft') is False and addr(x.get('from') or {})==data['email'].lower()}
        sent={x['internetMessageId'] for x in rows if x.get('id') in known and x.get('id') in visible and x.get('internetMessageId')}
        review=not known.issubset(visible) or not sent
        for row in rows:
            if row.get('id') in known and row.get('id') in visible:continue
            if row.get('isDraft') is True:continue
            try:
                recent=datetime.fromisoformat(row['receivedDateTime'].replace('Z','+00:00'))>datetime.fromisoformat(t['first_sent_at'].replace('Z','+00:00'))
                if not recent:continue
                rec=candidate(row,t,data['email'],sent,excluded)
            except (ValueError,TypeError,KeyError):review=True;continue
            if not rec:review=True;continue
            try:
                hh=hdrs(row);refs={x for v in hh.get('references',[])+hh.get('in-reply-to',[]) for x in re.findall(r'<[^<>\s]+>',v)}
                if not refs.intersection(sent):raise ValueError('Reference unavailable')
                if row.get('replyTo') and [addr(x) for x in row['replyTo']]!=[t['customer_email'].lower()]:raise ValueError('Reply-To mismatch')
                rec['p_body']=await complete_content(row,h)
            except (ValueError,TypeError,KeyError,UnicodeError,HTTPException):
                rec['p_body']=mail_content.REVIEW+rec['p_body'][:10000];review=True
            r=await m.rpc('gmail_record_reply',{'p_business':b,'p_generation':g,'p_thread':tid,**rec})
            if r.get('result') not in ('accepted','duplicate','ignored'):raise HTTPException(409,'Email connection changed')
            accepted+=int(r['result']=='accepted')
        try:
            if review:await mail_content.hold(m,b,g,tid);continue
            await mail_content.mark(m,b,g,tid,started);checked+=1
        except ValueError:raise HTTPException(409,'Mailbox scan changed') from None
    return {'checked':checked,'accepted':accepted,'external_actions':False}

async def prepare(data,b):
    if __package__:from . import email_engine as engine
    else:import email_engine as engine
    h=await access(b,data);ctx=data['context'];lead=ctx['lead'];recipient=str(engine.single_address(lead['email']));subject=lead['subject'].replace('\r',' ').replace('\n',' ').strip()
    if not subject or len(subject)>200:raise ValueError('Invalid subject')
    content={'contentType':'Text','content':data['body']};thread=ctx.get('thread_id')
    if ctx['source_key']=='initial':
        if thread:raise ValueError('Unexpected conversation')
        draft=await request('POST',GRAPH+'/messages',headers=h,json={'subject':subject,'body':content,'toRecipients':[{'emailAddress':{'address':recipient}}]})
    else:
        prefix='gmail:'+data['generation']+':'
        if not thread or not ctx['source_key'].startswith(prefix):raise ValueError('Invalid reply')
        pid=ctx['source_key'][len(prefix):];rows=await conversation(h,thread);matches=[x for x in rows if x.get('id')==pid and x.get('conversationId')==thread]
        if len(matches)!=1:raise ValueError('Parent missing')
        p=matches[0]
        if addr(p.get('from') or {})!=recipient.lower() or addr(p.get('sender') or {})!=recipient.lower() or p.get('isDraft') is not False:raise ValueError('Invalid parent')
        if p.get('replyTo') and [addr(x) for x in p['replyTo']]!=[recipient.lower()]:raise ValueError('Reply-To differs')
        if any(x.get('id')!=pid and x.get('isDraft') is False and (x.get('receivedDateTime') or '')>=p['receivedDateTime'] for x in rows):raise ValueError('Newer conversation activity')
        draft=await request('POST',GRAPH+'/messages/'+ident(pid)+'/createReply',headers=h,json={'message':{'body':content,'toRecipients':[{'emailAddress':{'address':recipient}}],'ccRecipients':[],'bccRecipients':[]}})
    did=draft['id']; ident(did); conv=draft['conversationId'];ident(conv)
    if ctx['source_key']!='initial':
        await request('PATCH',GRAPH+'/messages/'+ident(did),headers=h,json={'body':content,'toRecipients':[{'emailAddress':{'address':recipient}}],'ccRecipients':[],'bccRecipients':[]})
    draft=await request('GET',GRAPH+'/messages/'+ident(did),headers=h,params={'$select':'id,conversationId,isDraft,toRecipients,ccRecipients,bccRecipients,body'})
    if draft.get('id')!=did or draft.get('conversationId')!=conv or draft.get('isDraft') is not True or 'ccRecipients' not in draft or 'bccRecipients' not in draft or [addr(x) for x in draft.get('toRecipients',[])]!=[recipient.lower()] or draft.get('ccRecipients') or draft.get('bccRecipients') or (thread and conv!=thread):raise ValueError('Draft validation failed')
    body=draft.get('body') or {}
    if body.get('contentType','').lower()!='text' or (body.get('content') or '').replace('\r\n','\n').rstrip('\n')!=data['body'].replace('\r\n','\n').rstrip('\n'):raise ValueError('Draft text changed')
    return h,did,conv

async def send_prepared(h,did,conv):
    try:await request('POST',GRAPH+'/messages/'+ident(did)+'/send',headers=h)
    except HTTPException:pass # a lost response is not proof of rejection; read receipt only
    # A 202 is acceptance, not a durable sent-item receipt. Never blindly resend.
    for delay in (0,1,2):
        if delay:await asyncio.sleep(delay)
        try:p=await request('GET',GRAPH+'/messages/'+ident(did),headers=h,params={'$select':'id,conversationId,isDraft,sentDateTime'})
        except HTTPException:continue
        if p.get('id')==did and p.get('conversationId')==conv and p.get('isDraft') is False and p.get('sentDateTime'):return {'id':did,'threadId':conv}
    return {}
