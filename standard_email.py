"""TLS-only, app-password IMAP/SMTP adapter. No arbitrary customer-supplied hosts.
Credentials are bound to workspace/generation; no raw provider errors are returned.
SMTP acceptance is not proof of delivery. Automatic dispatch is gated by operator certification and bounded folder scans.
"""
import asyncio, base64, hashlib, imaplib, ipaddress, json, os, re, secrets, smtplib, socket, ssl
from contextlib import contextmanager
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, format_datetime
from uuid import UUID, uuid4
from typing import Annotated
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.routing import APIRoute
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr
if __package__: from . import gmail, email_health, mail_content
else: import gmail, email_health, mail_content
class SecretRoute(APIRoute):
    def get_route_handler(self):
        inner=super().get_route_handler()
        async def handler(request:Request):
            try:return await inner(request)
            except RequestValidationError:raise HTTPException(422,'Invalid email connection details') from None
        return handler
router=APIRouter(route_class=SecretRoute)
PREFIX='imap1:'
ID=re.compile(r'^[a-f0-9]{32,64}$')
HOST=re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
# Zoho regional/account-specific profiles must match settings displayed by Zoho.
PROFILES={'hostinger':('imap.hostinger.com','smtp.hostinger.com'), 'titan':('imap.titan.email','smtp.titan.email'), 'yahoo':('imap.mail.yahoo.com','smtp.mail.yahoo.com'), 'zoho':('imap.zoho.com','smtp.zoho.com'), 'zoho-business':('imappro.zoho.com','smtppro.zoho.com'), 'zoho-india':('imap.zoho.in','smtp.zoho.in'), 'zoho-india-business':('imappro.zoho.in','smtppro.zoho.in')}

def is_standard(data): return str(data.get('refresh_cipher') or '').startswith(PREFIX)
def profiles():
    if os.getenv('ENABLE_STANDARD_EMAIL','').lower()!='true':raise HTTPException(503,'Email provider unavailable')
    try:
        custom=json.loads(os.getenv('STANDARD_EMAIL_PROFILES','{}'))
        if not isinstance(custom,dict) or len(custom)>100:raise ValueError()
        result=dict(PROFILES)
        for name,pair in custom.items():
            if not re.fullmatch(r'[a-z0-9-]{1,40}',name) or name in result or not isinstance(pair,list) or len(pair)!=2 or not all(isinstance(h,str) and HOST.fullmatch(h) for h in pair):raise ValueError()
            result[name]=tuple(pair)
        return result
    except (ValueError,TypeError):raise HTTPException(503,'Email provider configuration unavailable') from None

def smtp_mode(profile):
    try:
        modes=json.loads(os.getenv('STANDARD_EMAIL_STARTTLS_PROFILES','[]'))
        if not isinstance(modes,list) or any(not isinstance(x,str) or x not in profiles() for x in modes):raise ValueError()
        return 'starttls' if profile in modes else 'implicit_tls'
    except (ValueError,TypeError):raise HTTPException(503,'Email transport configuration unavailable') from None

def key():
    try:k=base64.urlsafe_b64decode(os.environ['GMAIL_ENCRYPTION_KEY'])
    except Exception:k=b''
    if len(k)!=32:raise HTTPException(503,'Email credentials unavailable')
    return k

def seal(value,b,g):
    n=os.urandom(12); return PREFIX+base64.urlsafe_b64encode(n+AESGCM(key()).encrypt(n,json.dumps(value).encode(),f'standard:{b}:{g}'.encode())).decode()
def unseal(data,b,allow_profile_change=False):
    try:
        raw=base64.urlsafe_b64decode(data['refresh_cipher'][len(PREFIX):]);v=json.loads(AESGCM(key()).decrypt(raw[:12],raw[12:],f'standard:{b}:{data["generation"]}'.encode()))
        if v['email']!=data['email'].lower() or v['profile'] not in profiles():raise ValueError()
        if not allow_profile_change and (v.get('hosts')!=list(profiles()[v['profile']]) or v.get('smtp_mode','implicit_tls')!=smtp_mode(v['profile'])):raise ValueError()
        return v
    except Exception:raise HTTPException(503,'Email credentials unavailable') from None

def public_address(host,port):
    # Pin a checked DNS result for the actual socket; TLS still verifies original hostname.
    rows=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    ips=[r[4][0] for r in rows]
    if not ips or any(not ipaddress.ip_address(x).is_global or ipaddress.ip_address(x).is_multicast for x in ips):raise ValueError('Unsafe email host')
    return ips[0]

class SafeIMAP(imaplib.IMAP4_SSL):
    def _create_socket(self,timeout):
        raw=socket.create_connection((public_address(self.host,self.port),self.port),timeout)
        try:return self.ssl_context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise
class SafeSMTP(smtplib.SMTP_SSL):
    def _get_socket(self,host,port,timeout):
        raw=socket.create_connection((public_address(host,port),port),timeout)
        try:return self.context.wrap_socket(raw,server_hostname=host)
        except BaseException:raw.close();raise

class SafeSMTPStartTLS(smtplib.SMTP):
    def _get_socket(self,host,port,timeout):
        return socket.create_connection((public_address(host,port),port),timeout)

@contextmanager
def mailbox(v):
    host=v['hosts'][0];m=None
    try:
        m=SafeIMAP(host,993,ssl_context=ssl.create_default_context(),timeout=10)
        if m.login(v['email'],v['password'])[0]!='OK' or m.select('INBOX',readonly=True)[0]!='OK':raise ValueError('Mailbox unavailable')
        yield m
    finally:
        if m:
            try:m.logout()
            except Exception:pass
@contextmanager
def outgoing(v):
    host=v['hosts'][1];s=None
    try:
        if v.get('smtp_mode','implicit_tls')=='starttls':
            s=SafeSMTPStartTLS(host,587,timeout=10)
            if s.ehlo()[0]!=250 or not s.has_extn('starttls'):raise ValueError('Required encrypted transport unavailable')
            s.starttls(context=ssl.create_default_context())
            if s.ehlo()[0]!=250:raise ValueError('TLS handshake unavailable')
        else:s=SafeSMTP(host,465,timeout=10,context=ssl.create_default_context())
        s.login(v['email'],v['password']);yield s
    finally:
        if s:
            try:s.quit()
            except Exception:s.close()

def probe(v):
    try:
        # This is a capability report, not proof of absence of forwarding or hidden mail.
        if __package__:from . import standard_threads
        else:import standard_threads
        with mailbox(v) as m:
            try:count=len(standard_threads.folders(m))
            except (ValueError,imaplib.IMAP4.error):count=None
        with outgoing(v):pass
        return {'imap_authenticated':True,'smtp_authenticated':True,'folder_listing_available':count is not None,'selectable_folders':count,'automatic_eligibility':'operator_review_required'}
    except (imaplib.IMAP4.error,smtplib.SMTPAuthenticationError):raise email_health.ProviderFailure('reauthorization_required') from None
    except (OSError,ValueError,smtplib.SMTPException):raise email_health.ProviderFailure('provider_unavailable') from None
async def health(b,data):await asyncio.to_thread(probe,unseal(data,b))

class Credentials(BaseModel):
    model_config=ConfigDict(extra='forbid')
    email:EmailStr=Field(max_length=254)
    profile:str=Field(pattern=r'^[a-z0-9-]{1,40}$')
    password:SecretStr=Field(min_length=1,max_length=256)
    reconnect:bool=False

@router.get('/email/standard/profiles')
async def available(authorization:Annotated[str|None,Header()]=None):
    await gmail.core().user_id(authorization)
    return gmail.no_cache({'profiles':sorted(profiles())})
@router.post('/workspaces/{business}/email/standard')
async def connect(business:UUID,body:Credentials,authorization:Annotated[str|None,Header()]=None):
    if body.profile not in profiles():raise HTTPException(400,'Unsupported mail profile')
    password=body.password.get_secret_value()
    if any(ord(c)<32 or ord(c)>126 for c in password):raise HTTPException(400,'Use a supported app password')
    m=gmail.core();uid=await m.user_id(authorization);b=str(business);email=str(body.email).lower()
    # One database-backed claim per workspace per minute, before network access.
    claim=await m.rpc('standard_email_claim',{'p_user':uid,'p_business':b,'p_email':email,'p_reconnect':body.reconnect})
    if claim.get('result')!='ok':raise HTTPException({'forbidden':403,'rate_limited':429,'stale':409}.get(claim.get('result'),409),'Email connection unavailable')
    g=claim['generation']
    if body.reconnect and unseal({'refresh_cipher':claim['refresh_cipher'],'email':email,'generation':g},b,allow_profile_change=True)['profile']!=body.profile:raise HTTPException(409,'Reconnect using the original email profile')
    v={'profile':body.profile,'email':email,'password':password,'hosts':list(profiles()[body.profile]),'smtp_mode':smtp_mode(body.profile)}
    capabilities=await asyncio.to_thread(probe,v)
    r=await m.rpc('standard_email_finish',{'p_user':uid,'p_business':b,'p_generation':g,'p_claim':claim['claim'],'p_email':email,'p_refresh':seal(v,b,g),'p_reconnect':body.reconnect})
    if r.get('result')!='ok':raise HTTPException(409,'Email connection changed')
    status=await gmail.manage(business,authorization,'status')
    if isinstance(capabilities,dict):status={**status,'capabilities':capabilities}
    return gmail.no_cache(status)

def root_id(thread):
    if not ID.fullmatch(thread) or len(thread)!=32:raise ValueError('Invalid thread')
    return f'<sagi-{thread}@receptionist.engineerdesk.co>'
def references(msg):return {r for name in ('References','In-Reply-To') for h in msg.get_all(name,[]) for r in re.findall(r'<[^<>\s]+>',str(h))}
def candidate(msg,tracked,mail,received):
    expected=tracked['customer_email'].lower()
    if not expected or expected==mail.lower() or [a.lower() for _,a in getaddresses(msg.get_all('From',[]))]!=[expected]:return None
    if mail.lower() not in [a.lower() for _,a in getaddresses(msg.get_all('To',[])+msg.get_all('Cc',[]))]:return None
    if root_id(tracked['thread_id']) not in references(msg):return None
    if received<=datetime.fromisoformat(tracked['first_sent_at'].replace('Z','+00:00')):return None
    if mail_content.automated({k:msg.get_all(k,[]) for k in msg.keys()},msg.get_content_type()):return None
    mids=msg.get_all('Message-ID',[])
    if len(mids)!=1 or not re.fullmatch(r'<[^<>\s]{1,500}>',str(mids[0])):raise ValueError('Message identifier missing')
    # IMAP lacks the Gmail/Graph verified thread and sender semantics. Always hold for human review.
    part=msg.get_body(preferencelist=('plain',));body=part.get_content() if part else ''
    if not isinstance(body,str):body=''
    return {'p_message':hashlib.sha256(str(mids[0]).encode()).hexdigest(),'p_sender':expected,'p_body':'[Email requires manual review: IMAP sender/thread verification] '+body.replace('\x00','')[:19000],'p_received':received.isoformat()}

def read_threads(v,threads):
    out=[]
    try:
        with mailbox(v) as m:
            for t in threads:
                ref=root_id(t['thread_id']); typ,rows=m.uid('SEARCH',None,'OR','HEADER','References',f'"{ref}"','HEADER','In-Reply-To',f'"{ref}"')
                if typ!='OK' or not rows:raise ValueError('IMAP search failed')
                ids=rows[0].split()
                if len(ids)>100:raise ValueError('Thread exceeds safe sync bound')
                records=[]
                for uid in ids:
                    if not uid.isdigit():raise ValueError('Invalid UID')
                    typ,info=m.uid('FETCH',uid,'(RFC822.SIZE INTERNALDATE)')
                    meta=b' '.join(x for x in info if isinstance(x,bytes));size=re.search(rb'RFC822.SIZE (\d+)',meta);dt=re.search(rb'INTERNALDATE "([^"]+)"',meta)
                    if typ!='OK' or not size or not dt or int(size[1])>500000:raise ValueError('Message requires review')
                    received=datetime.strptime(dt[1].decode(),'%d-%b-%Y %H:%M:%S %z')
                    typ,body=m.uid('FETCH',uid,'(BODY.PEEK[])');raw=[x[1] for x in body if isinstance(x,tuple)]
                    if typ!='OK' or len(raw)!=1 or len(raw[0])>500000:raise ValueError('IMAP fetch incomplete')
                    rec=candidate(BytesParser(policy=policy.default).parsebytes(raw[0]),t,v['email'],received)
                    if rec:records.append(rec)
                out.append((t['thread_id'],records))
        return out
    except (OSError,imaplib.IMAP4.error,ValueError,TypeError,UnicodeError):raise HTTPException(502,'Tracked email sync requires attention') from None
def automatic_enabled():
    return os.getenv('ENABLE_STANDARD_EMAIL','').lower()=='true' and os.getenv('ENABLE_STANDARD_AUTO_EMAIL','').lower()=='true'

async def certified_scope(b,data,thread):
    r=await gmail.core().rpc('standard_thread_scope',{'p_business':b,'p_generation':data['generation'],'p_thread':thread})
    if r.get('result')!='ok':raise HTTPException(409,'Mailbox thread unavailable')
    return r

async def full_sync(b,data):
    if __package__: from . import standard_threads
    else: import standard_threads
    m=gmail.core();v=unseal(data,b);accepted=checked=0
    for t in data['threads']:
        started=datetime.now(timezone.utc).isoformat()
        scope=await certified_scope(b,data,t['thread_id'])
        if scope.get('approved') is not True:raise HTTPException(409,'Mailbox automation is not approved')
        try:rows=await asyncio.to_thread(standard_threads.scan,v,scope)
        except standard_threads.ReviewRequired:
            await mail_content.hold(m,b,data['generation'],t['thread_id']);continue
        except (OSError,imaplib.IMAP4.error,ValueError,TypeError,UnicodeError):raise HTTPException(502,'Complete mailbox scan unavailable') from None
        for row in rows:
            r=await m.rpc('gmail_record_reply',{'p_business':b,'p_generation':data['generation'],'p_thread':t['thread_id'],**row['record']})
            if r.get('result') not in ('accepted','duplicate','ignored'):raise HTTPException(409,'Email connection changed')
            accepted+=int(r['result']=='accepted')
        if any(not row['safe'] for row in rows):
            await mail_content.hold(m,b,data['generation'],t['thread_id']);continue
        r=await m.rpc('standard_mark_scanned',{'p_business':b,'p_generation':data['generation'],'p_thread':t['thread_id'],'p_started':started})
        if r.get('result')!='ok':raise HTTPException(409,'Mailbox connection changed')
        checked+=1
    return {'checked':checked,'accepted':accepted,'external_actions':False}

async def sync_data(b,data):
    if automatic_enabled():
        approved=await gmail.core().rpc('standard_automation_approved',{'p_business':b,'p_generation':data['generation']})
        if approved is True:return await full_sync(b,data)
    rows=await asyncio.to_thread(read_threads,unseal(data,b),data['threads']);m=gmail.core();accepted=0
    for thread,records in rows:
        for rec in records:
            r=await m.rpc('gmail_record_reply',{'p_business':b,'p_generation':data['generation'],'p_thread':thread,**rec})
            if r.get('result') not in ('accepted','duplicate','ignored'):raise HTTPException(409,'Email connection changed')
            accepted+=int(r['result']=='accepted')
        # No mark_checked: IMAP inbox-only coverage cannot establish absence of replies in other folders.
    return {'checked':len(rows),'accepted':accepted,'external_actions':False}

async def prepare(data,b,d):
    v=unseal(data,b);ctx=data['context'];lead=ctx['lead']
    parent=None
    if ctx['source_key']!='initial':
        if __package__: from . import standard_threads
        else: import standard_threads
        thread=ctx.get('thread_id');prefix=f"gmail:{data['generation']}:";source=ctx['source_key']
        if not thread or not source.startswith(prefix) or not re.fullmatch(r'[a-f0-9]{64}',source[len(prefix):]):raise ValueError('Invalid reply source')
        scope=await certified_scope(b,data,thread)
        try:rows=await asyncio.to_thread(standard_threads.scan,v,scope)
        except (OSError,imaplib.IMAP4.error,ValueError,TypeError,UnicodeError):raise ValueError('Mailbox thread requires review') from None
        parent=standard_threads.parent_for(rows,source[len(prefix):])
    elif ctx.get('thread_id'):raise ValueError('Unexpected existing thread')
    if __package__:from .email_engine import single_address
    else:from email_engine import single_address
    recipient=str(single_address(lead['email']));message_id=UUID(d).hex;thread=ctx.get('thread_id') or message_id
    msg=EmailMessage(policy=policy.SMTP);msg['From']=v['email'];msg['To']=recipient;subject=lead['subject'].replace('\r',' ').replace('\n',' ').strip()
    if not subject or len(subject)>200:raise ValueError('Invalid subject')
    if parent:
        subject=parent[0] if parent[0].lower().startswith('re:') else 'Re: '+parent[0]
        msg['In-Reply-To']=parent[1];msg['References']=root_id(thread)+' '+parent[1]
    msg['Subject']=subject;msg['Date']=format_datetime(datetime.now(timezone.utc));msg['Message-ID']=root_id(message_id);msg.set_content(data['body'])
    await asyncio.to_thread(probe,v)
    return v,msg,thread,recipient

def _send(v,msg,thread,recipient):
    accepted=False;match=None
    try:
        mid=str(msg.get('Message-ID',''));match=re.fullmatch(r'<sagi-([a-f0-9]{32})@receptionist\.engineerdesk\.co>',mid)
        if not match:return {}
        with outgoing(v) as s:
            if s.send_message(msg,from_addr=v['email'],to_addrs=[recipient]):return {}
            accepted=True # SMTP DATA was accepted; QUIT failure cannot undo that receipt.
    except (OSError,smtplib.SMTPException,ValueError):pass
    return {'id':match[1],'threadId':thread} if accepted and match else {} # never resend ambiguous DATA
async def send_prepared(*args):return await asyncio.to_thread(_send,*args)
