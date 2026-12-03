"""BillDesk Neo production adapter. No card data or trusted browser receipt."""
import base64,hashlib,hmac,html,json,os,re,secrets
from datetime import datetime,timezone,timedelta
from decimal import Decimal
from urllib.parse import urlsplit
from uuid import UUID,uuid4
from typing import Annotated
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter,Header,HTTPException,Request
from fastapi.responses import HTMLResponse
if __package__: from . import gmail
else: import gmail
router=APIRouter()
PRODUCTION='https://api.billdesk.com/payments/ve1_2/'
UAT='https://uat1.billdesk.com/u2/payments/ve1_2/'
IST=timezone(timedelta(hours=5,minutes=30))

def core():return gmail.core()
def b64(v):return base64.urlsafe_b64encode(v).rstrip(b'=').decode('ascii')
def un64(v):
    if not re.fullmatch(r'[A-Za-z0-9_-]*',v):raise ValueError('invalid base64')
    out=base64.urlsafe_b64decode(v+'='*(-len(v)%4))
    if b64(out)!=v:raise ValueError('noncanonical base64')
    return out

def packed(v):return json.dumps(v,separators=(',',':'),ensure_ascii=False).encode()
def header(c,kind):
    return {'alg':'HS256','kid':c['sign_kid'],'clientid':c['client']} if kind=='sign' else {'alg':'dir','enc':'A256GCM','kid':c['enc_kid'],'clientid':c['client']}

def seal(payload,c):
    protected=b64(packed(header(c,'enc')));iv=secrets.token_bytes(12)
    crypt=AESGCM(c['enc']).encrypt(iv,packed(payload),protected.encode())
    jwe='.'.join([protected,'',b64(iv),b64(crypt[:-16]),b64(crypt[-16:])]);head=b64(packed(header(c,'sign')))
    signing=head+'.'+b64(jwe.encode());return signing+'.'+b64(hmac.digest(c['sign'],signing.encode(),'sha256'))

def unseal(token,c):
    if not isinstance(token,str) or len(token)>100000:raise ValueError('invalid token')
    h,p,s=token.split('.'); signed=h+'.'+p
    if not hmac.compare_digest(un64(s),hmac.digest(c['sign'],signed.encode(),'sha256')):raise ValueError('invalid signature')
    if json.loads(un64(h))!=header(c,'sign'):raise ValueError('invalid header')
    h,empty,iv,ct,tag=un64(p).decode().split('.')
    if empty or json.loads(un64(h))!=header(c,'enc') or len(un64(iv))!=12 or len(un64(tag))!=16:raise ValueError('invalid encryption header')
    data=json.loads(AESGCM(c['enc']).decrypt(un64(iv),un64(ct)+un64(tag),h.encode()))
    if not isinstance(data,dict):raise ValueError('invalid response')
    return data

def cfg():
    if os.getenv('ENABLE_BILLDESK','').lower()!='true':raise HTTPException(503,'BillDesk payments unavailable')
    mode=os.getenv('BILLDESK_ENVIRONMENT','production')
    if mode not in ('production','uat'):raise HTTPException(503,'Unsupported BillDesk environment')
    prefix='BILLDESK_' if mode=='production' else 'BILLDESK_UAT_'
    if mode=='uat':
        db=urlsplit(os.getenv('SUPABASE_URL',''))
        staging=os.getenv('BILLDESK_UAT_PROJECT_REF','')
        if not re.fullmatch(r'[a-z0-9]{20}',staging) or staging=='nxlmobiziqhboubijqgx' or db.scheme!='https' or db.netloc!=staging+'.supabase.co':
            raise HTTPException(503,'BillDesk UAT requires the designated staging project')
    c={k:os.getenv(prefix+env,'') for k,env in [('merchant','MERCHANT_ID'),('client','CLIENT_ID'),('enc_kid','ENC_KID'),('sign_kid','SIGN_KID'),('base','PUBLIC_BASE'),('host','CHECKOUT_HOST')]}
    c['api_base']=UAT if mode=='uat' else PRODUCTION
    c['enc']=os.getenv(prefix+'ENC_KEY','').encode();c['sign']=os.getenv(prefix+'SIGN_KEY','').encode()
    try:
        u=urlsplit(c['base']);c['base']=c['base'].rstrip('/')
        if not (u.scheme=='https' and u.hostname and not u.username and not u.password and u.path in ('','/') and not u.query and not u.fragment):raise ValueError('base')
        if not (re.fullmatch(r'[A-Za-z0-9]{1,10}',c['merchant']) and all(c[k] for k in ('client','enc_kid','sign_kid')) and len(c['enc'])==32 and len(c['sign'])>=32 and c['enc']!=c['sign']):raise ValueError('keys')
        if not (re.fullmatch(r'[a-z0-9.-]+\.billdesk\.com',c['host']) and (c['host'].startswith('uat') if mode=='uat' else not c['host'].startswith('uat'))):raise ValueError('host')
    except (ValueError,AssertionError):raise HTTPException(503,'BillDesk configuration incomplete') from None
    return c

def amount(paise):
    if type(paise)!=int or not 100<=paise<=9999999999:raise ValueError('unsupported amount')
    return f'{paise//100}.{paise%100:02d}'

def matches(data,c,order,paise):
    a=data.get('amount');return data.get('mercid')==c['merchant'] and data.get('orderid')==order and data.get('currency')=='356' and isinstance(a,str) and bool(re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,2})?',a)) and Decimal(a)==Decimal(amount(paise))

def checkout(data,c,order,paise):
    if not matches(data,c,order,paise) or data.get('next_step')!='redirect' or data.get('status')!='ACTIVE':raise ValueError('order mismatch')
    links=[x for x in data['links'] if x.get('rel')=='redirect' and x.get('method','').upper()=='POST']
    if len(links)!=1:raise ValueError('invalid redirect')
    link=links[0];url=link['href'];u=urlsplit(url);p=link['parameters']
    if u.scheme!='https' or u.netloc!=c['host'] or u.query or u.fragment or not u.path.startswith('/pgi/'):raise ValueError('invalid checkout host')
    if p.get('mercid')!=c['merchant'] or p.get('bdorderid')!=data.get('bdorderid') or not re.fullmatch(r'[A-Za-z0-9]{1,80}',p.get('bdorderid','')) or not re.fullmatch(r'[A-Za-z0-9._~-]{1,8192}',p.get('rdata','')):raise ValueError('invalid checkout parameters')
    return {'href':url,'merchantid':c['merchant'],'bdorderid':p['bdorderid'],'rdata':p['rdata']}

async def provider(c,path,data,trace=None):
    if path not in ('orders/create','transactions/get'):raise ValueError('invalid endpoint')
    async with httpx.AsyncClient(timeout=15,follow_redirects=False) as client:
        r=await client.post(c.get('api_base',PRODUCTION)+path,content=seal(data,c),headers={'Content-Type':'application/jose','Accept':'application/jose','BD-Traceid':trace or uuid4().hex,'BD-Timestamp':datetime.now(IST).strftime('%Y%m%d%H%M%S')})
        r.raise_for_status();return unseal(r.text,c)

def auth_result(r):
    if r.get('result')!='ok':raise HTTPException(403 if r.get('result')=='forbidden' else 409,'Billing operation unavailable; refresh or contact support')
    return r

def payment_enabled():
    try:cfg();return True
    except HTTPException:return False

@router.get('/workspaces/{business}/billing')
async def listing(business:UUID,authorization:Annotated[str|None,Header()]=None):
    m=core();u=await m.user_id(authorization);r=auth_result(await m.rpc('billing_list',{'p_user':u,'p_business':str(business)}));return gmail.no_cache({**r,'checkout_enabled':payment_enabled(),'platform_paise':75000})

@router.post('/workspaces/{business}/billing/{invoice}/checkout')
async def start(business:UUID,invoice:UUID,request:Request,authorization:Annotated[str|None,Header()]=None):
    m=core();u=await m.user_id(authorization);c=cfg()
    token=secrets.token_urlsafe(32);order=uuid4().hex
    r=auth_result(await m.rpc('billing_reserve',{'p_user':u,'p_business':str(business),'p_invoice':str(invoice),'p_order':order,'p_hash':hashlib.sha256(token.encode()).hexdigest()}))
    if r.get('reuse') is True:return gmail.no_cache({'checkout_url':c['base']+'/billing/billdesk/launch/'+token})
    result=None
    try:
        from ipaddress import ip_address
        ip=str(ip_address(request.client.host)) if request.client else ''
        data={'mercid':c['merchant'],'orderid':order,'order_date':datetime.now(IST).isoformat(timespec='seconds'),'amount':amount(r['amount_paise']),'currency':'356','ru':c['base']+'/billing/billdesk/return','itemcode':'DIRECT','device':{'init_channel':'internet','ip':ip,'user_agent':request.headers.get('user-agent','')[:500],'accept_header':'text/html'}}
        result=checkout(await provider(c,'orders/create',data,order),c,order,r['amount_paise'])
    except Exception:pass # persisted uncertain reservation; never create a second order blindly
    await m.rpc('billing_order_finish',{'p_order':order,'p_checkout':result})
    if result is None:raise HTTPException(502,'Payment order uncertain; contact support. Do not retry payment.')
    return gmail.no_cache({'checkout_url':c['base']+'/billing/billdesk/launch/'+token})

@router.get('/billing/billdesk/launch/{token}')
async def launch(token:str):
    c=cfg()
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):raise HTTPException(404,'Checkout unavailable')
    r=await core().rpc('billing_launch',{'p_hash':hashlib.sha256(token.encode()).hexdigest()})
    if not isinstance(r,dict):raise HTTPException(404,'Checkout expired or already opened')
    u=urlsplit(r['href'])
    if u.scheme!='https' or u.netloc!=c['host'] or u.query or u.fragment or not u.path.startswith('/pgi/'):raise HTTPException(503,'Checkout unavailable')
    fields=''.join(f'<input type="hidden" name="{k}" value="{html.escape(r[k],quote=True)}">' for k in ('merchantid','bdorderid','rdata'))
    return HTMLResponse(f'<!doctype html><meta name="viewport" content="width=device-width"><h1>BillDesk secure checkout</h1><form method="POST" action="{html.escape(r["href"],quote=True)}">{fields}<button type="submit">Continue to BillDesk</button></form>',headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':f"default-src 'none'; form-action https://{c['host']}; frame-ancestors 'none'; base-uri 'none'"})

@router.api_route('/billing/billdesk/return',methods=['GET','POST'])
async def returned():
    # Never use untrusted redirect or form fields to mark an invoice paid. Worker verifies independently.
    return HTMLResponse('<!doctype html><h1>Return to AI Receptionist</h1><p>Check payment status in Billing. This page is not a payment confirmation.</p>',headers={'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"})

async def reconcile(c,r):
    if r.get('status')=='paid':return 'paid'
    try:
        d=await provider(c,'transactions/get',{'mercid':c['merchant'],'orderid':r['order_id']})
        tx=d.get('transactionid','')
        if not matches(d,c,r['order_id'],r['amount_paise']):return 'pending_verification'
        if d.get('auth_status')=='0399':
            observed=await core().rpc('commercial_observe_failure',{'p_order':r['order_id'],'p_amount':r['amount_paise']})
            return 'failed' if observed is True else 'pending_verification'
        if d.get('auth_status')!='0300' or d.get('transaction_error_type')!='success' or not isinstance(tx,str) or not re.fullmatch(r'[A-Za-z0-9]{14,35}',tx):return 'pending_verification'
        ok=await core().rpc('billing_confirm_receipt',{'p_order':r['order_id'],'p_amount':r['amount_paise'],'p_tx':tx})
        return 'paid' if ok is True else 'pending_verification'
    except Exception:return 'pending_verification'

@router.post('/workspaces/{business}/billing/{invoice}/verify')
async def verify(business:UUID,invoice:UUID,authorization:Annotated[str|None,Header()]=None):
    m=core();u=await m.user_id(authorization);c=cfg()
    r=auth_result(await m.rpc('billing_lookup',{'p_user':u,'p_business':str(business),'p_invoice':str(invoice)}));return gmail.no_cache({'status':await reconcile(c,r)})

async def cycle():
    m=core()
    if os.getenv('ENABLE_BILLING_DRAFTS','').lower()=='true':await m.rpc('billing_tick',{})
    try:c=cfg()
    except HTTPException:return 'disabled'
    r=await m.rpc('billing_reconcile_next',{})
    if r.get('result')!='ok':return 'idle'
    return await reconcile(c,r)

async def meter(business,source,tokens):
    # Meter real lead processing only.
    if type(tokens)!=int or not 0<tokens<=10000000:tokens=None
    await core().rpc('billing_ai',{'p_business':str(business),'p_source':source,'p_tokens':tokens})
