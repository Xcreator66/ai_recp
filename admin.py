"""Separate operator API. Disabled by default; server-verified identity + MFA + DB allowlist."""
import base64,json,os,time
from datetime import date
from pathlib import Path
from typing import Annotated,Literal
from uuid import UUID
from fastapi import APIRouter,Header,HTTPException,Query
from fastapi.responses import FileResponse,JSONResponse
from pydantic import BaseModel,ConfigDict,Field,StrictBool,model_validator
if __package__:
    from . import gmail
else:
    import gmail
router=APIRouter()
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
    return FileResponse(asset_file('index.html'),headers={'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'})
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
