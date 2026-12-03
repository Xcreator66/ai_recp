"""Workspace marketing materials, consent and one-attempt scheduled delivery."""
import hashlib
import hmac
import json
import os
import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field, HttpUrl, TypeAdapter, model_validator

if __package__:
    from . import gmail
else:
    import gmail

router = APIRouter()
ROOT = '/workspaces/{business}/marketing'
Auth = Annotated[str | None, Header()]
EMAIL = TypeAdapter(EmailStr)
PHONE = re.compile(r'^\+[1-9][0-9]{6,14}$')
CHANNEL = Literal['email', 'whatsapp']


class Input(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)


class Material(Input):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=1000)
    kind: Literal['text', 'image', 'video']
    media_url: HttpUrl | None = None

    @model_validator(mode='after')
    def media(self):
        if self.kind == 'text' and self.media_url is not None:
            raise ValueError('Text material cannot contain a media URL')
        if self.kind != 'text':
            u = self.media_url
            if not u or u.scheme != 'https' or u.username or u.password or len(str(u)) > 2000:
                raise ValueError('Use a public HTTPS media URL')
        return self


class Address(Input):
    channel: CHANNEL
    address: str = Field(min_length=3, max_length=320)

    @model_validator(mode='after')
    def normalize_address(self):
        if self.channel == 'email':
            self.address = str(EMAIL.validate_python(self.address)).lower()
        elif not PHONE.fullmatch(self.address):
            raise ValueError('Use an international number with country code')
        return self


class Contact(Address):
    evidence: str = Field(min_length=5, max_length=500)
    explicit_consent: Literal[True]


class Schedule(Input):
    asset_id: UUID
    channel: CHANNEL
    scheduled_at: datetime
    audience_size: int = Field(ge=1, le=1000)

    @model_validator(mode='after')
    def time_zone(self):
        if self.scheduled_at.tzinfo is None:
            raise ValueError('Scheduled time must include the timezone')
        return self


def settings():
    try:
        accounts = json.loads(os.getenv('MARKETING_ACCOUNTS_JSON', '{}'))
        if not isinstance(accounts, dict):
            raise ValueError()
        for tenant, cfg in accounts.items():
            UUID(tenant)
            if not isinstance(cfg, dict):
                raise ValueError()
        return accounts
    except (ValueError, TypeError):
        raise HTTPException(503, 'Marketing account configuration unavailable') from None


def graph_version():
    v = os.getenv('WHATSAPP_GRAPH_VERSION', '')
    return v if re.fullmatch(r'v[1-9][0-9]*\.[0-9]+', v) else None


def public_base():
    raw = os.getenv('MARKETING_PUBLIC_URL', '').rstrip('/')
    return raw if re.fullmatch(r'https://[a-z0-9.-]+(?::[0-9]+)?', raw) else None


def wa_configured(cfg):
    return bool(graph_version() and cfg.get('wa_token') and re.fullmatch(r'[0-9]{4,32}', str(cfg.get('phone_id', '')))
                and os.getenv('WHATSAPP_WEBHOOK_VERIFY_TOKEN') and os.getenv('WHATSAPP_APP_SECRET'))


def routes(accounts):
    available = {}
    for tenant, cfg in accounts.items():
        modes = {}
        if cfg.get('resend_key') and re.fullmatch(r'[^\s@,<>]+@[^\s@,<>]+\.[^\s@,<>]+', cfg.get('sender', '')) and public_base():
            modes['email'] = True
        if wa_configured(cfg) and re.fullmatch(r'[A-Za-z_]{2,12}', cfg.get('language', '')):
            templates = cfg.get('templates', {})
            for kind in ('text','image','video'):
                if isinstance(templates, dict) and re.fullmatch(r'[a-z0-9_]{1,128}', templates.get(kind, '')):
                    modes['whatsapp_' + kind] = cfg['phone_id']
        if modes:
            available[tenant] = modes
    return available


async def manage(business, auth, action, data=None):
    core = gmail.core()
    user = await core.user_id(auth)
    result = await core.rpc('marketing_manage', {'p_user':user, 'p_business':str(business),
                                                 'p_action':action, 'p_data':data or {}})
    code = result.get('result')
    if code != 'ok':
        messages = {'forbidden':'Business owner access required', 'suppressed':'This recipient opted out',
                    'invalid_time':'Choose a future time within one year', 'missing':'Record unavailable',
                    'link_required':'Link WhatsApp first', 'link_conflict':'Contact support to change the linked number',
                    'audience_changed':'Audience changed. Refresh the count and confirm again.'}
        raise HTTPException(403 if code=='forbidden' else 409, messages.get(code,'Marketing action unavailable'))
    return result


@router.get(ROOT)
async def status(business: UUID, authorization: Auth=None):
    state = await manage(business, authorization, 'status')
    cfg = settings().get(str(business), {})
    state['can_link'] = wa_configured(cfg)
    state['routes'] = list(routes({str(business): cfg}).get(str(business), {}))
    state['dispatch_enabled'] = dispatch_enabled()
    state['rc7_campaign_scheduling'] = rc7_scheduling_enabled()
    state['rc7_campaign_dispatch'] = rc7_dispatch_enabled()
    return gmail.no_cache(state)


@router.post(ROOT+'/materials')
async def add_material(business: UUID, body: Material, authorization: Auth=None):
    return await manage(business, authorization, 'asset', body.model_dump(mode='json'))


@router.post(ROOT+'/contacts')
async def add_contact(business: UUID, body: Contact, authorization: Auth=None):
    return await manage(business, authorization, 'contact', body.model_dump())


@router.post(ROOT+'/withdraw')
async def withdraw(business: UUID, body: Address, authorization: Auth=None):
    return await manage(business, authorization, 'withdraw', body.model_dump())


@router.post(ROOT+'/schedule')
async def schedule(business: UUID, body: Schedule, authorization: Auth=None):
    if rc7_scheduling_enabled():
        raise HTTPException(409,'Review and approve the exact campaign audience in the updated app.')
    state = await manage(business, authorization, 'status')
    selected = next((asset for asset in state['assets'] if asset['id'] == str(body.asset_id)), None)
    if not selected:
        raise HTTPException(404, 'Material unavailable')
    mode = 'email' if body.channel == 'email' else 'whatsapp_' + selected['kind']
    if not dispatch_enabled() or mode not in routes(settings()).get(str(business), {}):
        raise HTTPException(409, 'Delivery for this channel and format is paused. Save the material and schedule once the sender is ready.')
    return await manage(business, authorization, 'schedule', body.model_dump(mode='json'))


@router.post(ROOT+'/campaigns/{campaign}/cancel')
async def cancel(business: UUID, campaign: UUID, authorization: Auth=None):
    return await manage(business, authorization, 'cancel', {'id':str(campaign)})


@router.post(ROOT+'/whatsapp/link')
async def link(business: UUID, authorization: Auth=None):
    await manage(business, authorization, 'status')
    cfg = settings().get(str(business), {})
    if not wa_configured(cfg):
        raise HTTPException(409, 'Request a WhatsApp Business connection from support')
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            response = await client.get(f'https://graph.facebook.com/{graph_version()}/{cfg["phone_id"]}',
                params={'fields':'id,display_phone_number'}, headers={'Authorization':'Bearer '+cfg['wa_token']})
            response.raise_for_status()
            data = response.json()
            if str(data['id']) != cfg['phone_id'] or not data.get('display_phone_number'):
                raise ValueError()
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        raise HTTPException(409, 'WhatsApp Business could not verify this number') from None
    return await manage(business, authorization, 'link', {'phone_id':cfg['phone_id'],'display_number':data['display_phone_number']})


@router.post(ROOT+'/whatsapp/unlink')
async def unlink(business: UUID, authorization: Auth=None):
    return await manage(business, authorization, 'unlink')


@router.get('/marketing/unsubscribe/{token}', response_class=HTMLResponse)
async def optout_page(token: UUID):
    return HTMLResponse('<!doctype html><meta name="viewport" content="width=device-width"><title>Unsubscribe</title>'
                        '<form method="post"><button>Stop marketing emails from this business</button></form>',
                        headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer'})


@router.post('/marketing/unsubscribe/{token}', response_class=PlainTextResponse)
async def optout(token: UUID):
    await gmail.core().rpc('marketing_optout', {'p_token':str(token), 'p_phone_id':None, 'p_address':None})
    return 'Your unsubscribe request has been recorded.'


@router.get('/marketing/whatsapp/webhook', response_class=PlainTextResponse)
async def verify_webhook(request: Request):
    query = request.query_params
    expected = os.getenv('WHATSAPP_WEBHOOK_VERIFY_TOKEN')
    if not expected or query.get('hub.mode') != 'subscribe' or not hmac.compare_digest(query.get('hub.verify_token','').encode(), expected.encode()):
        raise HTTPException(403,'Invalid subscription')
    return query.get('hub.challenge','')


@router.post('/marketing/whatsapp/webhook')
async def whatsapp_webhook(request: Request):
    secret = os.getenv('WHATSAPP_APP_SECRET')
    if not secret:
        raise HTTPException(503,'Webhook unavailable')
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 1048576:
            raise HTTPException(413,'Webhook too large')
        body.extend(chunk)
    signature = 'sha256=' + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.encode(), request.headers.get('x-hub-signature-256','').encode()):
        raise HTTPException(403,'Invalid signature')
    try:
        data = json.loads(body)
        for entry in data.get('entry',[]):
            for change in entry.get('changes',[]):
                value = change['value']
                phone_id = value.get('metadata',{}).get('phone_number_id')
                for message in value.get('messages',[]):
                    button = message.get('button',{})
                    choices = (message.get('text',{}).get('body',''), button.get('text',''),button.get('payload',''))
                    stop = any(str(x).strip().casefold() in ('stop','unsubscribe','stop promotions','stop marketing') for x in choices)
                    address = '+' + message.get('from','')
                    if stop and PHONE.fullmatch(address):
                        await gmail.core().rpc('marketing_optout', {'p_token':None,'p_phone_id':phone_id,'p_address':address})
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(422,'Invalid webhook') from None
    return {'ok':True}


def rc7_scheduling_enabled():
    return all(os.getenv(flag,'').lower()=='true' for flag in ('ENABLE_RC7_REVIEW','ENABLE_RC7_CAMPAIGN_SCHEDULING'))

def rc7_dispatch_enabled():
    return rc7_scheduling_enabled() and dispatch_enabled() and os.getenv('ENABLE_RC7_CAMPAIGN_DISPATCH','').lower()=='true'

def dispatch_enabled():
    return all(os.getenv(flag,'').lower() == 'true' for flag in ('ENABLE_MARKETING_DISPATCH','ENABLE_USAGE_GUARD'))


async def submit(job, cfg):
    async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
        if job['channel'] == 'email':
            unsubscribe = f'{public_base()}/marketing/unsubscribe/{job["optout"]}'
            pieces = [job['body']]
            if job['media_url']:
                pieces.append(job['media_url'])
            pieces.append('Unsubscribe: ' + unsubscribe)
            response = await client.post('https://api.resend.com/emails',
                headers={'Authorization':'Bearer '+cfg['resend_key'],'Idempotency-Key':'sagi-marketing/'+job['id']},
                json={'from':cfg['sender'],'to':[job['address']],'subject':job['title'],'text':'\n\n'.join(pieces),
                      'headers':{'List-Unsubscribe':'<'+unsubscribe+'>','List-Unsubscribe-Post':'List-Unsubscribe=One-Click'}})
            response.raise_for_status()
            receipt = response.json()['id']
        else:
            kind = job['kind']
            components = []
            if kind != 'text':
                components.append({'type':'header','parameters':[{'type':kind,kind:{'link':job['media_url']}}]})
            components.append({'type':'body','parameters':[{'type':'text','text':' '.join(job['body'].split())}]})
            response = await client.post(f'https://graph.facebook.com/{graph_version()}/{cfg["phone_id"]}/messages',
                headers={'Authorization':'Bearer '+cfg['wa_token']},
                json={'messaging_product':'whatsapp','to':job['address'].lstrip('+'),'type':'template',
                      'template':{'name':cfg['templates'][kind],'language':{'code':cfg['language']},'components':components}})
            response.raise_for_status()
            receipt = response.json()['messages'][0]['id']
    if not isinstance(receipt,str) or not receipt or len(receipt)>300:
        raise ValueError('Missing receipt')
    return receipt


async def cycle():
    if not dispatch_enabled():
        return 'disabled'
    accounts = settings()
    paths = routes(accounts)
    if not paths:
        return 'not_configured'
    rpc = gmail.core().rpc
    if rc7_dispatch_enabled():
        paths['_rc7_approved'] = True
    job = await rpc('marketing_claim', {'p_routes':paths})
    if job['result'] != 'send':
        return job['result']
    receipt = None
    if job.get('rc7_approved') is True and not rc7_dispatch_enabled():
        # Never submit an RC7 job after rollout is paused. The reservation is
        # conservatively retained and this job is not silently retried.
        await rpc('marketing_finish', {'p_id':job['id'],'p_state':'rejected','p_provider':None})
        return 'processed'
    try:
        receipt = await submit(job, accounts[job['business']])
        state = 'accepted'
    except httpx.HTTPStatusError as error:
        state = 'rejected' if 400 <= error.response.status_code < 500 and error.response.status_code != 408 else 'uncertain'
    except (httpx.HTTPError, KeyError, TypeError, ValueError, IndexError):
        state = 'uncertain'
    await rpc('marketing_finish', {'p_id':job['id'],'p_state':state,'p_provider':receipt})
    return 'processed'
