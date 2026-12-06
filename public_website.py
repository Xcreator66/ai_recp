"""Public intake only. No browser gets a privileged credential or tenant ID."""
import hashlib,hmac,html,os,re,time,uuid
from pathlib import Path
from urllib.parse import urlsplit
from typing import Annotated,Literal
import dns.asyncresolver
from fastapi import APIRouter,Header,HTTPException,Request
from fastapi.responses import HTMLResponse,JSONResponse,Response
from pydantic import BaseModel,ConfigDict,Field,field_validator,ValidationError

if __package__: from . import public_protection,contact_verification,phone_verification
else: import public_protection,contact_verification,phone_verification

router=APIRouter()
ASSETS=Path(__file__).resolve().parent/'public_assets'
DOMAIN=re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$')

def core():
    if __package__: from . import main
    else: import main
    return main

def enabled():
    if os.getenv('ENABLE_PUBLIC_WEBSITE','').lower()!='true': raise HTTPException(503,'Website gateway not enabled')

def domain_value(value):
    value=value.strip().lower()
    if not value: return ''
    if '://' in value:
        u=urlsplit(value)
        if u.scheme!='https' or u.username or u.password or u.port or u.path not in ('','/') or u.query or u.fragment: raise ValueError('Enter HTTPS domain only')
        value=u.hostname or ''
    value=value.rstrip('.')
    if not DOMAIN.fullmatch(value) or value.endswith(('.local','.localhost','.internal','.test','.invalid','.example')): raise ValueError('Enter a public domain')
    return value

def origin_domain(value):
    try:
        u=urlsplit(value or '')
        if u.scheme=='https' and not u.username and not u.password and not u.port: return domain_value(u.hostname or '')
    except ValueError: pass
    return ''

class SiteConfig(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    domain:str=Field(default='',max_length=270)
    additional_domains:list[str]=Field(default_factory=list,max_length=5)
    @field_validator('additional_domains')
    @classmethod
    def valid_aliases(cls,values):
        normalized=[domain_value(v) for v in values]
        if not all(normalized): raise ValueError('Enter public hostnames')
        return list(dict.fromkeys(normalized))
    mode:Literal['popup','floating','embedded']='popup'
    title:str=Field(default='Contact us',min_length=1,max_length=100)
    accent:str=Field(default='#151515',pattern=r'^#[0-9a-fA-F]{6}$')
    auto_intake:bool=False
    @field_validator('domain')
    @classmethod
    def valid_domain(cls,v): return domain_value(v)

async def manage(business,action,auth,config=None):
    enabled(); m=core(); user=await m.user_id(auth)
    result=await m.rpc('public_site_manage',{'p_user':user,'p_business':str(business),'p_action':action,'p_config':config or {}})
    if result.get('result')=='forbidden': raise HTTPException(403,'Owner access required')
    if result.get('result')!='ok': raise HTTPException(409,'Website changed; refresh and retry')
    return result.get('site')

@router.get('/workspaces/{business}/website/public')
async def status(business:uuid.UUID,authorization:Annotated[str|None,Header()]=None):
    return JSONResponse({'site':await manage(business,'status',authorization)},headers={'Cache-Control':'no-store'})

@router.put('/workspaces/{business}/website/public')
async def save(business:uuid.UUID,config:SiteConfig,authorization:Annotated[str|None,Header()]=None):
    if config.auto_intake: raise HTTPException(409,'Automatic public intake not approved by operator')
    return JSONResponse({'site':await manage(business,'save',authorization,config.model_dump())},headers={'Cache-Control':'no-store'})

@router.delete('/workspaces/{business}/website/public')
async def disable(business:uuid.UUID,authorization:Annotated[str|None,Header()]=None):
    return JSONResponse({'site':await manage(business,'disable',authorization)},headers={'Cache-Control':'no-store'})

async def dns_verified(domain,site):
    try:
        answers=await dns.asyncresolver.resolve('_sagi-verification.'+domain+'.','TXT',lifetime=5,search=False)
        return any(b''.join(r.strings).decode('ascii',errors='replace')=='sagi-site='+site for r in answers)
    except (dns.exception.DNSException,OSError): return False

@router.post('/workspaces/{business}/website/public/verify')
async def verify(business:uuid.UUID,authorization:Annotated[str|None,Header()]=None):
    s=await manage(business,'status',authorization)
    if not s or not s['enabled'] or not s['domain']: raise HTTPException(409,'Save a website domain first')
    if not await dns_verified(s['domain'],s['site_id']): raise HTTPException(409,'DNS verification record not found')
    return JSONResponse({'site':await manage(business,'verify',authorization,{'site_id':s['site_id'],'domain':s['domain']})},headers={'Cache-Control':'no-store'})

def auto_allowed():
    # Public submissions cannot establish ownership of the supplied contact details.
    return False

async def get_site(site,observed=''):
    enabled(); result=await core().rpc('public_site_get',{'p_site':str(site),'p_observed_domain':observed})
    if result.get('result')!='ok': raise HTTPException(404,'Form unavailable')
    return result

def token(site,mode,domain='',stamp=None):
    stamp=int(time.time()) if stamp is None else stamp
    data=f'public-form:v1:{site}:{mode}:{domain}:{stamp}'
    sig=hmac.new(core().config()[3].encode(),data.encode(),hashlib.sha256).hexdigest()
    return f'{stamp}.{sig}'

def valid_token(site,mode,domain,value):
    stamp,sep,sig=value.partition('.')
    if not sep or not stamp.isascii() or not stamp.isdigit() or len(stamp)>12: return False
    age=time.time()-int(stamp)
    return 2<=age<=7200 and hmac.compare_digest(token(site,mode,domain,int(stamp)),value)

@router.get('/embed.js')
async def embed():
    enabled(); return Response((ASSETS/'embed.js').read_text(),media_type='application/javascript',headers={'Cache-Control':'public, max-age=300','X-Content-Type-Options':'nosniff'})

@router.get('/public/form.js')
async def form_js():
    enabled(); return Response((ASSETS/'form.js').read_text(),media_type='application/javascript',headers={'Cache-Control':'public, max-age=300','X-Content-Type-Options':'nosniff'})

def allowed_hosts(site):
    return list(dict.fromkeys(domain_value(x) for x in [site.get('domain',''),*site.get('additional_domains',[])] if x))

@router.get('/public/sites/{site}/widget')
async def widget_config(site:uuid.UUID,request:Request):
    origin=request.headers.get('origin',''); domain=origin_domain(origin)
    s=await get_site(site)
    if not domain or origin!='https://'+domain or domain not in allowed_hosts(s):
        raise HTTPException(403,'Website origin not registered')
    return JSONResponse({'mode':s['mode']},headers={'Access-Control-Allow-Origin':origin,'Vary':'Origin','Cache-Control':'no-store'})

@router.get('/form/{site}',response_class=HTMLResponse)
async def form(site:uuid.UUID,request:Request,embedded:bool=False):
    observed=origin_domain(request.headers.get('referer')) if embedded else ''
    s=await get_site(site,observed)
    hosts=allowed_hosts(s)
    if embedded and (not hosts or (observed and observed not in hosts)): raise HTTPException(404,'Embed unavailable')
    ancestors=' '.join('https://'+host for host in hosts) if embedded else "'none'"
    protection=public_protection.settings()
    widget=''; script=''; csp_extra=''
    if protection:
        widget=f'<div class="cf-turnstile" data-sitekey="{html.escape(protection[0],quote=True)}" data-action="sagi_enquiry" data-cdata="{site}"></div>'
        script='<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
        csp_extra=' https://challenges.cloudflare.com'
    title=html.escape(s['title']); accent=s['accent'] if re.fullmatch(r'#[0-9a-fA-F]{6}',s['accent']) else '#151515'; challenge=token(site,'form')
    body=f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><style>
*{{box-sizing:border-box}}body{{margin:0;padding:20px;background:white;color:#161616;font:15px system-ui,sans-serif}}main{{max-width:440px;margin:auto}}h1{{font-size:24px;margin:0 0 16px}}label{{display:block;margin:10px 0 4px;font-weight:600}}input:not([type=checkbox]),textarea{{width:100%;padding:10px;border:1px solid #777;border-radius:8px;font:inherit}}textarea{{min-height:90px;resize:vertical}}button{{width:100%;margin:14px 0 0;padding:12px;border:2px solid {accent};background:#151515;color:white;border-radius:8px;font:inherit;cursor:pointer}}.check{{font-weight:400;display:flex;align-items:start;gap:8px;font-size:13px}}.hp{{position:absolute;left:-10000px}}small{{display:block;margin-top:10px;color:#555}}#result{{margin-top:10px;min-height:1.2em}}</style></head><body><main><h1>{title}</h1><form id="enquiry" data-site="{site}" data-token="{challenge}">
<label for="name">Name</label><input id="name" name="name" autocomplete="name" required maxlength="120"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="email" required maxlength="254"><label for="phone">Phone (optional)</label><input id="phone" name="phone" type="tel" autocomplete="tel" maxlength="32"><label for="subject">Subject</label><input id="subject" name="subject" required maxlength="200"><label for="enquiry-text">How can we help?</label><textarea id="enquiry-text" name="enquiry" required maxlength="8000"></textarea><div class="hp" aria-hidden="true"><label>Leave blank<input name="website_honeypot" tabindex="-1" autocomplete="off" maxlength="200"></label></div><label class="check"><input type="checkbox" name="call_consent">I agree to receive a phone verification SMS and an automated follow-up call about this enquiry (optional).</label><small>By submitting, you request a response by email from this business. Sagi processes your enquiry on its behalf. Please do not include sensitive personal or payment information.</small>{widget}<button type="submit">Send enquiry</button><div id="result" role="status" aria-live="polite"></div></form><small>Powered by Sagi · EngineerDesk</small></main>{script}<script src="/public/form.js" defer></script></body></html>'''
    return HTMLResponse(body,headers={'Cache-Control':'no-store','Content-Security-Policy':f"default-src 'none'; script-src 'self'{csp_extra}; style-src 'unsafe-inline'; connect-src 'self'{csp_extra}; frame-src 'self'{csp_extra}; form-action 'none'; base-uri 'none'; frame-ancestors {ancestors}",'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'})

async def external_origin(site,request):
    origin=request.headers.get('origin',''); domain=origin_domain(origin)
    s=await get_site(site)
    if not domain or origin!='https://'+domain or domain!=s['domain'] or not s['verified']: raise HTTPException(403,'Verified website origin required')
    return domain,{'Access-Control-Allow-Origin':origin,'Vary':'Origin','Cache-Control':'no-store'}

@router.get('/public/sites/{site}/challenge')
async def challenge(site:uuid.UUID,request:Request):
    domain,headers=await external_origin(site,request)
    if public_protection.settings(): return JSONResponse({'detail':'Use the Sagi hosted form or signed server integration'},status_code=403,headers=headers)
    return JSONResponse({'token':token(site,'existing',domain)},headers=headers)

@router.options('/public/sites/{site}/intake')
async def preflight(site:uuid.UUID,request:Request):
    _,headers=await external_origin(site,request)
    return Response(status_code=204,headers={**headers,'Access-Control-Allow-Methods':'POST','Access-Control-Allow-Headers':'Content-Type, X-Sagi-Form-Token, X-Sagi-Form-Mode','Access-Control-Max-Age':'300'})

@router.post('/public/sites/{site}/intake')
async def intake(site:uuid.UUID,request:Request):
    enabled(); m=core(); mode=request.headers.get('x-sagi-form-mode','form'); domain=''; headers={'Cache-Control':'no-store'}
    if mode=='existing': domain,headers=await external_origin(site,request)
    elif mode!='form': raise HTTPException(400,'Invalid form mode')
    if not valid_token(site,mode,domain,request.headers.get('x-sagi-form-token','')): return JSONResponse({'detail':'Form expired or submitted too quickly. Refresh and try again.'},status_code=403,headers=headers)
    if request.headers.get('content-type','').split(';')[0].lower()!='application/json': return JSONResponse({'detail':'JSON required'},status_code=415,headers=headers)
    body=bytearray()
    async for chunk in request.stream():
        if len(body)+len(chunk)>m.MAX_BODY: return JSONResponse({'detail':'Payload too large'},status_code=413,headers=headers)
        body.extend(chunk)
    try: payload=m.Enquiry.model_validate_json(bytes(body))
    except ValidationError: return JSONResponse({'detail':'Invalid enquiry. Check your details.'},status_code=422,headers=headers)
    try: await public_protection.verify(site,mode,request.headers.get('x-sagi-bot-token',''))
    except HTTPException as exc: return JSONResponse({'detail':exc.detail},status_code=exc.status_code,headers=headers)
    result=await m.rpc('public_site_accept',{'p_site':str(site),'p_event':str(payload.event_id),'p_fingerprint':m.fingerprint(payload),'p_payload':payload.model_dump(mode='json',exclude={'event_id','website_honeypot'}),'p_domain':domain,'p_auto_allowed':auto_allowed()})
    state=result.get('result')
    if state in ('accepted','duplicate'):
        verification=state=='accepted' and mode=='form' and await contact_verification.issue(site,payload.event_id,str(payload.email))
        return JSONResponse({'status':'verification_required' if verification else 'received'},status_code=202,headers=headers)
    if state=='rate_limited': return JSONResponse({'detail':'Too many enquiries. Try again later.'},status_code=429,headers={**headers,'Retry-After':'60'})
    return JSONResponse({'detail':'Form unavailable'},status_code=404 if state=='missing' else 503,headers=headers)

@router.post('/public/sites/{site}/verify-email')
async def verify_email(site:uuid.UUID,request:Request):
    enabled(); return await contact_verification.confirm(site,request)

@router.post('/public/sites/{site}/verify-phone')
async def verify_phone(site:uuid.UUID,request:Request):
    enabled(); return await phone_verification.confirm(site,request)
