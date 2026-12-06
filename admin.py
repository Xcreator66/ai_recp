"""Separate operator API. Disabled by default; server-verified identity + MFA + DB allowlist."""
import base64,json,os,re,time
from datetime import date
from pathlib import Path
from typing import Annotated,Literal
from uuid import UUID
import httpx
from fastapi import APIRouter,Header,HTTPException,Query
from fastapi.responses import FileResponse,JSONResponse
from pydantic import BaseModel,ConfigDict,EmailStr,Field,StrictBool,model_validator
if __package__:
    from . import gmail
else:
    import gmail
router=APIRouter()
ADMIN_CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
TOTP_CODE=re.compile(r'^[0-9]{6}$')
# Full release layout and flattened deployment layout are both supported.
HERE=Path(__file__).resolve().parent
ASSETS=HERE/'admin_assets' if (HERE/'admin_assets').is_dir() else HERE.parent/'admin'

def asset_file(name):
    path=ASSETS/name
    if not path.is_file():raise HTTPException(503,'Administration assets unavailable')
    return path

def enabled():return os.getenv('ENABLE_PLATFORM_ADMIN','').lower()=='true'
async def actor(auth):
    if not enabled():raise HTTPException(404,'Admin disabled')
    uid=await gmail.core().user_id(auth) # verifies token against Supabase before reading signed claims
    try:
        token=auth.split(' ',1)[1];parts=token.split('.')
        if len(parts)!=3 or len(parts[1])>16000:raise ValueError()
        claims=json.loads(base64.urlsafe_b64decode(parts[1]+'='*(-len(parts[1])%4)))
        if claims['sub']!=uid or claims['aal']!='aal2' or float(claims['exp'])<=time.time() or not UUID(claims['session_id']):raise ValueError()
    except (AttributeError,KeyError,ValueError,TypeError,IndexError):raise HTTPException(403,'Verified MFA session required')
    return uid

def result(data):
    if data.get('result')!='ok':raise HTTPException({'forbidden':403,'missing':404,'blocked':409}.get(data.get('result'),503),'Admin request rejected')
    return JSONResponse(data,headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


def _jwt_claims(token: str) -> dict:
    try:
        parts=token.split('.')
        if len(parts)!=3 or len(parts[1])>16000:raise ValueError()
        claims=json.loads(base64.urlsafe_b64decode(parts[1]+'='*(-len(parts[1])%4)))
        if not isinstance(claims,dict):raise ValueError()
        return claims
    except (AttributeError,ValueError,TypeError,IndexError):
        return {}


async def _is_platform_admin(uid: str) -> bool:
    url,_,service,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            r=await client.get(
                f'{url}/rest/v1/platform_admins',
                params={'user_id':f'eq.{uid}','active':'eq.true','select':'user_id'},
                headers={'apikey':service,'Authorization':f'Bearer {service}'},
            )
            if r.status_code!=200:raise HTTPException(503,'Administrator allowlist check unavailable')
            rows=r.json()
            return isinstance(rows,list) and any(str(row.get('user_id',''))==uid for row in rows if isinstance(row,dict))
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError):
        raise HTTPException(503,'Administrator allowlist check unavailable') from None


async def _auth_user(access_token: str) -> tuple[str, dict]:
    url,anon,_,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            r=await client.get(f'{url}/auth/v1/user',headers={'apikey':anon,'Authorization':f'Bearer {access_token}'})
            if r.status_code in (401,403):raise HTTPException(401,'Session expired or invalid. Sign in again.')
            r.raise_for_status()
            data=r.json()
            uid=str(UUID(data['id']))
            if data.get('is_anonymous') or not data.get('email_confirmed_at'):
                raise HTTPException(403,'Verified administrator email address required.')
            return uid,data
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError,KeyError):
        raise HTTPException(503,'Authentication service unavailable') from None


async def _revoke_token(access_token: str) -> None:
    if not access_token:return
    try:
        url,anon,_,_=gmail.core().config()
        async with httpx.AsyncClient(timeout=5,follow_redirects=False) as client:
            await client.post(f'{url}/auth/v1/logout?scope=local',headers={'apikey':anon,'Authorization':f'Bearer {access_token}'})
    except (HTTPException,httpx.HTTPError):
        pass


async def _bearer_admin(auth: str | None) -> tuple[str, str, dict]:
    if not enabled():raise HTTPException(404,'Admin disabled')
    if not auth or not auth.startswith('Bearer '):raise HTTPException(401,'Sign in required')
    token=auth.split(' ',1)[1].strip()
    if not token:raise HTTPException(401,'Sign in required')
    uid,user_data=await _auth_user(token)
    if not await _is_platform_admin(uid):
        await _revoke_token(token)
        raise HTTPException(403,'Account is not authorized in public.platform_admins.')
    return uid,token,user_data


def _safe_auth_error(response: httpx.Response, fallback: str) -> HTTPException:
    msg=''
    code=response.status_code
    try:
        payload=response.json()
        raw=' '.join(str(payload.get(k) or '') for k in ('msg','error_description','message','error_code','code')).lower()
        if 'invalid login' in raw or 'invalid grant' in raw or 'invalid_credentials' in raw:msg='Invalid email or password.'
        elif 'email not confirmed' in raw:msg='Verify your administrator email address before signing in.'; code=403
        elif 'rate limit' in raw or response.status_code==429:msg='Too many authentication attempts. Wait a moment and try again.'; code=429
        elif 'totp' in raw or 'verification code' in raw or 'invalid_mfa' in raw or 'challenge' in raw:msg='Invalid or expired 6-digit verification code.'; code=401
        elif 'refresh_token' in raw or 'expired' in raw:msg='Session expired. Sign in again.'; code=401
    except ValueError:
        pass
    if code>=500:return HTTPException(503,'Authentication service unavailable')
    return HTTPException(401 if code in (400,422) else code,msg or fallback)


def _qr_data_url(raw_qr: str) -> str:
    s=(raw_qr or '').strip()
    if s.startswith('data:image/svg+xml;base64,'):return s
    if s.startswith('data:image/svg+xml;utf-8,'):
        svg=s.split(',',1)[1]
    else:
        svg=s
    if '<svg' not in svg.lower():raise ValueError('Invalid QR SVG')
    return 'data:image/svg+xml;base64,'+base64.b64encode(svg.encode('utf-8')).decode('ascii')


class AdminLogin(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    email:EmailStr
    password:str=Field(min_length=6,max_length=256)


class AdminMfaEnroll(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    friendly_name:str=Field(default='SAGI Operations TOTP',min_length=2,max_length=64)


class AdminMfaChallenge(BaseModel):
    model_config=ConfigDict(extra='forbid')
    factor_id:UUID


class AdminMfaVerify(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    factor_id:UUID
    challenge_id:UUID|None=None
    code:str=Field(min_length=6,max_length=6,pattern=r'^[0-9]{6}$')


class AdminRefresh(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    refresh_token:str=Field(min_length=10,max_length=4096)


@router.post('/admin/api/auth/login')
async def auth_login(body: AdminLogin):
    if not enabled():raise HTTPException(404,'Admin disabled')
    url,anon,_,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            r=await client.post(
                f'{url}/auth/v1/token',
                params={'grant_type':'password'},
                headers={'apikey':anon},
                json={'email':str(body.email),'password':body.password},
            )
            if r.status_code!=200:raise _safe_auth_error(r,'Invalid email or password.')
            tok_data=r.json()
            access_token=str(tok_data.get('access_token') or '')
            if not access_token:raise HTTPException(503,'Authentication response incomplete')
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError):
        raise HTTPException(503,'Authentication service unavailable') from None

    try:
        uid,user_data=await _auth_user(access_token)
        if not await _is_platform_admin(uid):
            await _revoke_token(access_token)
            raise HTTPException(403,'Account is authenticated but not authorized in public.platform_admins.')
    except HTTPException:
        raise

    claims=_jwt_claims(access_token)
    factors=[
        {'id':f['id'],'friendly_name':str(f.get('friendly_name') or 'Authenticator')}
        for f in (user_data.get('factors') or [])
        if isinstance(f,dict) and f.get('factor_type')=='totp' and f.get('status')=='verified' and f.get('id')
    ]
    return result({
        'result':'ok',
        'user_id':uid,
        'email':str(user_data.get('email') or body.email),
        'aal':str(claims.get('aal') or 'aal1'),
        'mfa_enrolled':bool(factors),
        'factors':factors,
        'access_token':access_token,
        'refresh_token':str(tok_data.get('refresh_token') or ''),
        'expires_in':int(tok_data.get('expires_in') or 3600),
        'expires_at':tok_data.get('expires_at'),
    })


@router.post('/admin/api/auth/mfa/enroll')
async def auth_mfa_enroll(body: AdminMfaEnroll,authorization: Annotated[str|None,Header()]=None):
    _,token,user_data=await _bearer_admin(authorization)
    verified=[f for f in (user_data.get('factors') or []) if isinstance(f,dict) and f.get('factor_type')=='totp' and f.get('status')=='verified']
    if verified:
        raise HTTPException(409,'TOTP MFA is already enrolled for this account. Enter your 6-digit code.')

    url,anon,_,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            for stale in [f for f in (user_data.get('factors') or []) if isinstance(f,dict) and f.get('factor_type')=='totp' and f.get('status')=='unverified' and f.get('id')][:10]:
                await client.delete(f"{url}/auth/v1/factors/{stale['id']}",headers={'apikey':anon,'Authorization':f'Bearer {token}'})
            er=await client.post(
                f'{url}/auth/v1/factors',
                headers={'apikey':anon,'Authorization':f'Bearer {token}'},
                json={'factor_type':'totp','issuer':'EngineerDesk SAGI','friendly_name':body.friendly_name},
            )
            if er.status_code!=200:raise _safe_auth_error(er,'Unable to start TOTP MFA enrollment.')
            edata=er.json()
            factor_id=str(UUID(edata['id']))
            totp=edata.get('totp') or {}
            qr_url=_qr_data_url(totp.get('qr_code',''))
            ch=await client.post(
                f'{url}/auth/v1/factors/{factor_id}/challenge',
                headers={'apikey':anon,'Authorization':f'Bearer {token}'},
                json={},
            )
            if ch.status_code!=200:raise _safe_auth_error(ch,'Unable to prepare TOTP verification challenge.')
            cdata=ch.json()
            challenge_id=str(UUID(cdata['id']))
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError,KeyError):
        raise HTTPException(503,'MFA enrollment unavailable') from None

    return result({
        'result':'ok',
        'factor_id':factor_id,
        'challenge_id':challenge_id,
        'qr_data_url':qr_url,
        'manual_secret':str(totp.get('secret') or ''),
    })


@router.post('/admin/api/auth/mfa/challenge')
async def auth_mfa_challenge(body: AdminMfaChallenge,authorization: Annotated[str|None,Header()]=None):
    _,token,_=await _bearer_admin(authorization)
    url,anon,_,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            r=await client.post(
                f'{url}/auth/v1/factors/{body.factor_id}/challenge',
                headers={'apikey':anon,'Authorization':f'Bearer {token}'},
                json={},
            )
            if r.status_code!=200:raise _safe_auth_error(r,'Unable to create MFA challenge.')
            data=r.json()
            return result({'result':'ok','challenge_id':str(UUID(data['id'])),'expires_at':data.get('expires_at')})
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError,KeyError):
        raise HTTPException(503,'MFA challenge unavailable') from None


@router.post('/admin/api/auth/mfa/verify')
async def auth_mfa_verify(body: AdminMfaVerify,authorization: Annotated[str|None,Header()]=None):
    uid,token,_=await _bearer_admin(authorization)
    url,anon,_,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            cid=str(body.challenge_id) if body.challenge_id else None
            if not cid:
                ch=await client.post(
                    f'{url}/auth/v1/factors/{body.factor_id}/challenge',
                    headers={'apikey':anon,'Authorization':f'Bearer {token}'},
                    json={},
                )
                if ch.status_code!=200:raise _safe_auth_error(ch,'Unable to initiate MFA verification.')
                cid=str(UUID(ch.json()['id']))
            vr=await client.post(
                f'{url}/auth/v1/factors/{body.factor_id}/verify',
                headers={'apikey':anon,'Authorization':f'Bearer {token}'},
                json={'challenge_id':cid,'code':body.code},
            )
            if vr.status_code!=200:raise _safe_auth_error(vr,'Invalid or expired 6-digit verification code.')
            vdata=vr.json()
            new_access=str(vdata.get('access_token') or '')
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError,KeyError):
        raise HTTPException(503,'MFA verification unavailable') from None

    claims=_jwt_claims(new_access)
    try:
        valid_aal2=(claims.get('sub')==uid and claims.get('aal')=='aal2' and float(claims.get('exp',0))>time.time() and bool(UUID(str(claims.get('session_id','')))))
    except ValueError:
        valid_aal2=False
    if not valid_aal2:
        raise HTTPException(403,'Session failed AAL2 MFA verification.')
    if not await _is_platform_admin(uid):
        await _revoke_token(new_access)
        raise HTTPException(403,'Account is not authorized in public.platform_admins.')

    return result({
        'result':'ok',
        'user_id':uid,
        'aal':'aal2',
        'access_token':new_access,
        'refresh_token':str(vdata.get('refresh_token') or ''),
        'expires_in':int(vdata.get('expires_in') or 3600),
        'expires_at':vdata.get('expires_at'),
    })


@router.post('/admin/api/auth/refresh')
async def auth_refresh(body: AdminRefresh):
    if not enabled():raise HTTPException(404,'Admin disabled')
    url,anon,_,_=gmail.core().config()
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            r=await client.post(
                f'{url}/auth/v1/token',
                params={'grant_type':'refresh_token'},
                headers={'apikey':anon},
                json={'refresh_token':body.refresh_token},
            )
            if r.status_code!=200:raise _safe_auth_error(r,'Session expired. Sign in again.')
            rdata=r.json()
            new_access=str(rdata.get('access_token') or '')
            if not new_access:raise HTTPException(401,'Session expired. Sign in again.')
    except HTTPException:
        raise
    except (httpx.HTTPError,ValueError):
        raise HTTPException(503,'Session refresh unavailable') from None

    uid,_=await _auth_user(new_access)
    if not await _is_platform_admin(uid):
        await _revoke_token(new_access)
        raise HTTPException(403,'Administrator authorization revoked in public.platform_admins.')
    claims=_jwt_claims(new_access)
    if claims.get('aal')!='aal2':
        raise HTTPException(403,'MFA AAL2 session required.')
    return result({
        'result':'ok',
        'user_id':uid,
        'aal':'aal2',
        'access_token':new_access,
        'refresh_token':str(rdata.get('refresh_token') or body.refresh_token),
        'expires_in':int(rdata.get('expires_in') or 3600),
        'expires_at':rdata.get('expires_at'),
    })


@router.post('/admin/api/auth/logout')
async def auth_logout(authorization: Annotated[str|None,Header()]=None):
    if not enabled():raise HTTPException(404,'Admin disabled')
    if authorization and authorization.startswith('Bearer '):
        await _revoke_token(authorization.split(' ',1)[1].strip())
    return result({'result':'ok'})


class CallReceipt(BaseModel):
    model_config = ConfigDict(extra='forbid')
    sid: str = Field(pattern=r'^[A-Za-z0-9_-]{1,128}$')


@router.post('/admin/api/workspaces/{business}/calls/{call}/reconcile')
async def reconcile_call(business: UUID, call: UUID, body: CallReceipt, authorization: Annotated[str|None,Header()]=None):
    if __package__: from . import telephony
    else: import telephony
    uid = await actor(authorization)
    rpc = gmail.core().rpc
    params = {'p_actor': uid, 'p_business': str(business), 'p_call': str(call)}
    result(await rpc('rc7_phone_operator_receipt', {**params, 'p_sid': None}))
    config = telephony.receipt_config()
    if config is None:
        raise HTTPException(503, 'Provider lookup unavailable')
    scoped = telephony.scoped(config, business)
    try:
        data = await telephony.details(scoped, body.sid)
        if data.get('CustomField') != str(call):
            raise HTTPException(409, 'Provider record belongs to a different call')
        result(await rpc('rc7_phone_operator_receipt', {**params, 'p_sid': body.sid}))
        return result(await telephony.reconcile(scoped, str(call)))
    except (telephony.httpx.HTTPError, ValueError, TypeError, KeyError):
        raise HTTPException(503, 'Authoritative call details unavailable') from None

class Rates(BaseModel):
    model_config=ConfigDict(extra='forbid')
    start_month:date
    email_paise:Annotated[int,Field(strict=True,ge=0,le=100000)]
    call_minute_paise:Annotated[int,Field(strict=True,ge=0,le=100000)]
    ai_ktoken_paise:Annotated[int,Field(strict=True,ge=0,le=100000)]
    tax_bps:Annotated[int,Field(strict=True,ge=0,le=10000)]
    tax_included:StrictBool
    @model_validator(mode='after')
    def month(self):
        if self.start_month.day!=1:raise ValueError('First day of month required')
        return self
class Action(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    action:Literal['pause_all','resume_all','suspend','reactivate','note','configure_rates','issue_invoice']
    business_id:UUID|None=None
    reason:str=Field(min_length=5,max_length=300)
    confirm:StrictBool
    rates:Rates|None=None
    invoice_id:UUID|None=None
    @model_validator(mode='after')
    def shape(self):
        if not self.confirm:raise ValueError('Explicit confirmation required')
        if (self.business_id is None)!=(self.action in ('pause_all','resume_all')):raise ValueError('Invalid target')
        if (self.rates is not None)!=(self.action=='configure_rates') or (self.invoice_id is not None)!=(self.action=='issue_invoice'):raise ValueError('Invalid action details')
        return self

@router.get('/admin')
async def page():
    if not enabled():raise HTTPException(404,'Admin disabled')
    return FileResponse(asset_file('index.html'),headers={'Cache-Control':'no-store','Content-Security-Policy':ADMIN_CSP,'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'})
@router.get('/admin/assets/{name}')
async def asset(name:Literal['app.js','style.css','commercial.js','customer.js']):
    if not enabled():raise HTTPException(404,'Admin disabled')
    return FileResponse(asset_file(name),headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
@router.get('/admin/api/dashboard')
async def dashboard(offset:Annotated[int,Query(ge=0,le=1000000)]=0,authorization:Annotated[str|None,Header()]=None):
    uid=await actor(authorization)
    return result(await gmail.core().rpc('platform_dashboard',{'p_actor':uid,'p_offset':offset}))
@router.get('/admin/api/workspaces/{business}')
async def workspace(business:UUID,authorization:Annotated[str|None,Header()]=None):
    uid=await actor(authorization)
    return result(await gmail.core().rpc('platform_workspace',{'p_actor':uid,'p_business':str(business)}))
class ExpenseMatch(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    expense_reference:str=Field(min_length=1,max_length=150)
    provider:str=Field(min_length=1,max_length=80)
    line_reference:str=Field(min_length=1,max_length=150)
    kind:Literal['ai','email','call','verification_email','sms','marketing_email','whatsapp','media_upload','media_download']
    source_id:UUID
    amount_paise:Annotated[int,Field(strict=True,gt=0,le=100000000000)]
    reason:str=Field(min_length=5,max_length=300)

@router.get('/admin/api/workspaces/{business}/commercial/expense-matches')
async def expense_matches(business:UUID,offset:Annotated[int,Query(ge=0,le=1000000)]=0,authorization:Annotated[str|None,Header()]=None):
    uid=await actor(authorization)
    return result(await gmail.core().rpc('rc7_provider_expense_report',{'p_actor':uid,'p_business':str(business),'p_offset':offset}))

@router.post('/admin/api/workspaces/{business}/commercial/expense-matches')
async def match_expense(business:UUID,body:ExpenseMatch,authorization:Annotated[str|None,Header()]=None):
    uid=await actor(authorization)
    return result(await gmail.core().rpc('rc7_match_provider_expense',{
        'p_actor':uid,'p_business':str(business),'p_reference':body.expense_reference,
        'p_provider':body.provider,'p_line':body.line_reference,'p_kind':body.kind,
        'p_source':str(body.source_id),'p_amount':body.amount_paise,'p_reason':body.reason}))

@router.post('/admin/api/action')
async def action(body:Action,authorization:Annotated[str|None,Header()]=None):
    uid=await actor(authorization)
    data=body.rates.model_dump(mode='json') if body.rates else {'invoice_id':str(body.invoice_id)} if body.invoice_id else {}
    return result(await gmail.core().rpc('platform_action',{'p_actor':uid,'p_action':body.action,'p_business':str(body.business_id) if body.business_id else None,'p_reason':body.reason,'p_data':data}))
