"""Workspace marketing materials, consent and one-attempt scheduled delivery."""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field, HttpUrl, TypeAdapter, model_validator

if __package__:
    from . import email_engine, gmail
    from .rc7.marketing_sales import classify_intent
else:
    import email_engine, gmail
    from rc7.marketing_sales import classify_intent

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
    objective: str | None = Field(default=None, min_length=1, max_length=240)
    segment: str | None = Field(default=None, min_length=1, max_length=80)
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
    segment: str | None = Field(default=None, min_length=1, max_length=80)


class DraftRequest(Input):
    request_id: UUID
    title: str = Field(min_length=1, max_length=120)
    objective: str = Field(min_length=1, max_length=240)
    segment: str | None = Field(default=None, min_length=1, max_length=80)


class ReplyReview(Input):
    action: Literal['qualify', 'dismiss', 'optout']
    lead_id: UUID | None = None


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
    try:
        email_engine.ai_config()
        state['rc7_draft_preview_enabled'] = os.getenv('ENABLE_USAGE_GUARD', '').lower() == 'true'
    except HTTPException:
        state['rc7_draft_preview_enabled'] = False
    state['rc7_reply_review_enabled'] = bool(reply_domain(cfg) and cfg.get('resend_webhook_secret') and cfg.get('resend_key'))
    return gmail.no_cache(state)


def reply_domain(cfg):
    value = cfg.get('resend_reply_domain')
    if isinstance(value, str) and len(value) <= 253 and re.fullmatch(
            r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', value):
        return value
    return None


def owner_result(data, allowed):
    code = data.get('result') if isinstance(data, dict) else None
    if code == 'forbidden':
        raise HTTPException(403, 'Business owner access required')
    if code == 'missing':
        raise HTTPException(404, 'Record unavailable')
    if code in ('conflict', 'ambiguous', 'blocked'):
        raise HTTPException(409, {'conflict':'The request conflicts with an existing record.',
                                  'ambiguous':'Several customer records match this reply. Choose the correct record.',
                                  'blocked':'This customer requires review.'}[code])
    if code not in allowed:
        raise HTTPException(503, 'Marketing action unavailable')
    return data


@router.post(ROOT+'/draft-preview')
async def draft_preview(business: UUID, body: DraftRequest, authorization: Auth=None):
    core = gmail.core()
    user = await core.user_id(authorization)
    if os.getenv('ENABLE_USAGE_GUARD', '').lower() != 'true':
        raise HTTPException(503, 'Spending protection is required for an assisted draft')
    params = {'p_business': str(business), 'p_user': user, 'p_request': str(body.request_id)}
    started = owner_result(await core.rpc('rc7_marketing_draft_begin', {
        **params, 'p_objective': body.objective, 'p_title': body.title, 'p_segment': body.segment,
    }), ('generate', 'ready', 'pending', 'review_required'))
    if started['result'] != 'generate':
        return gmail.no_cache(started)
    # Existing evidence selection reserves metered AI usage and verifies literal
    # quotations. No customer data, audience records or message history are needed.
    attempt = (str(business), started['attempt'])
    context = {'knowledge': started['knowledge'], 'messages': [], '_usage_guard': attempt, '_billing': attempt,
               'lead': {'subject': body.title, 'enquiry': body.objective}}
    try:
        selection = await email_engine.select_evidence(context)
    except HTTPException:
        await core.rpc('rc7_marketing_draft_complete', {**params, 'p_evidence': []})
        raise
    evidence = selection['evidence'] if selection['status'] == 'review' else []
    result = await core.rpc('rc7_marketing_draft_complete', {**params, 'p_evidence': evidence})
    return gmail.no_cache(owner_result(result, ('ready', 'review_required')))


@router.post(ROOT+'/materials')
async def add_material(business: UUID, body: Material, authorization: Auth=None):
    return await manage(business, authorization, 'asset', body.model_dump(mode='json'))


@router.post(ROOT+'/contacts')
async def add_contact(business: UUID, body: Contact, authorization: Auth=None):
    return await manage(business, authorization, 'contact', body.model_dump(exclude_unset=True))


@router.post(ROOT+'/withdraw')
async def withdraw(business: UUID, body: Address, authorization: Auth=None):
    return await manage(business, authorization, 'withdraw', body.model_dump())


@router.post(ROOT+'/schedule')
async def schedule(business: UUID, body: Schedule, authorization: Auth=None):
    if __package__: from . import config_center
    else: import config_center
    cfg_rt = await config_center.effective_config(strict=True)
    if cfg_rt.get('maintenance_mode') or not cfg_rt.get('config_available', True):
        raise HTTPException(503, 'Platform is in maintenance mode; campaign scheduling is paused')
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


@router.post('/marketing/unsubscribe/one-click/{token}', response_class=PlainTextResponse)
async def one_click_optout(token: UUID):
    return await optout(token)


async def verified_resend_body(request, secret):
    if not isinstance(secret, str) or not secret.startswith('whsec_'):
        raise HTTPException(503, 'Delivery notifications unavailable')
    try:
        key = base64.b64decode(secret[6:], validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(503, 'Delivery notifications unavailable') from None
    if len(key) < 16:
        raise HTTPException(503, 'Delivery notifications unavailable')
    message_id = request.headers.get('svix-id', '')
    timestamp = request.headers.get('svix-timestamp', '')
    signatures = request.headers.get('svix-signature', '')
    if (not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', message_id)
            or not re.fullmatch(r'[0-9]{1,12}', timestamp)
            or abs(time.time() - int(timestamp)) > 300 or len(signatures) > 1024):
        raise HTTPException(403, 'Invalid delivery notification')
    body = bytearray()
    signed_prefix = f'{message_id}.{timestamp}.'.encode('ascii')
    mac = hmac.new(key, signed_prefix, hashlib.sha256)
    async for chunk in request.stream():
        if len(body) + len(chunk) > 131072:
            raise HTTPException(413, 'Delivery notification too large')
        mac.update(chunk)
        body.extend(chunk)
    expected = b'v1,' + base64.b64encode(mac.digest())
    if not any(hmac.compare_digest(expected, item.encode()) for item in signatures.split()):
        raise HTTPException(403, 'Invalid delivery notification')
    return message_id, body


@router.post('/marketing/resend/{business}/webhook')
async def resend_webhook(business: UUID, request: Request):
    cfg = settings().get(str(business), {})
    event, body = await verified_resend_body(request, cfg.get('resend_webhook_secret'))
    try:
        payload = json.loads(body)
        if payload['type'] == 'email.received':
            await campaign_reply(str(business), cfg, payload['data'])
            return {'ok': True}
        if payload['type'] not in ('email.delivered', 'email.bounced', 'email.complained', 'email.suppressed'):
            return {'ok': True}
        data = payload['data']
        job = (data.get('tags') or {}).get('sagi_job')
        if job is None:  # Other messages on this Resend account.
            return {'ok': True}
        destinations = data['to']
        if not isinstance(destinations, list) or len(destinations) != 1:
            raise ValueError()
        params = {'p_business': str(business), 'p_job': str(UUID(job)), 'p_provider': str(UUID(data['email_id'])),
                  'p_event': event, 'p_kind': payload['type'].split('.')[1],
                  'p_address': str(EMAIL.validate_python(destinations[0])).lower()}
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        raise HTTPException(422, 'Invalid delivery notification') from None
    result = await gmail.core().rpc('rc7_marketing_receipt', params)
    if result.get('result') == 'conflict':
        raise HTTPException(409, 'Delivery receipt conflicts with existing evidence')
    if result.get('result') not in ('recorded', 'replayed', 'ignored'):
        raise HTTPException(503, 'Delivery receipt unavailable')
    return {'ok': True}


async def campaign_reply(business, cfg, data):
    domain = reply_domain(cfg)
    destinations = data.get('to')
    if not domain or not isinstance(destinations, list) or len(destinations) != 1:
        return
    match = re.fullmatch(r'reply-([0-9a-f-]{36})@' + re.escape(domain), destinations[0].lower())
    if not match:
        return
    job = str(UUID(match.group(1)))
    inbound = str(UUID(data['email_id']))
    sender = str(EMAIL.validate_python(data['from'])).lower()
    params = {'p_business': business, 'p_job': job, 'p_inbound': inbound, 'p_sender': sender}
    rpc = gmail.core().rpc
    candidate = await rpc('rc7_marketing_reply_candidate', params)
    if candidate in ('replayed', 'ignored'):
        return
    if candidate != 'eligible' or not cfg.get('resend_key'):
        raise HTTPException(503, 'Reply lookup unavailable')
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            async with client.stream('GET', f'https://api.resend.com/emails/receiving/{inbound}',
                    params={'html_format':'cid'}, headers={'Authorization':'Bearer '+cfg['resend_key']}) as response:
                response.raise_for_status()
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(content) + len(chunk) > 2_000_000:
                        raise HTTPException(413, 'Received email exceeds processing limit')
                    content.extend(chunk)
                message = json.loads(content)
    except (httpx.HTTPError, ValueError, RecursionError):
        raise HTTPException(503, 'Received email unavailable') from None
    if (message.get('id') != inbound or message.get('from', '').lower() != sender
            or message.get('to') != destinations or (message.get('authentication') or {}).get('dmarc') != 'pass'):
        return
    # Only plain text is retained. Ignore HTML, attachment URLs and mail headers.
    subject = ' '.join((message.get('subject') or '').split())[:200] or 'Campaign reply'
    body = (message.get('text') or '').replace('\x00','').strip()[:4000]
    received = datetime.fromisoformat(message['created_at'].replace('Z','+00:00'))
    if received.tzinfo is None:
        raise ValueError('Missing time zone')
    result = await rpc('rc7_marketing_reply', {**params, 'p_subject':subject,'p_body':body,
                    'p_received':received.isoformat(),'p_intent':classify_intent(body)})
    if result.get('result') not in ('recorded','replayed','ignored'):
        raise HTTPException(503, 'Reply could not be recorded')


@router.get(ROOT+'/replies')
async def marketing_replies(business: UUID, authorization: Auth=None):
    core = gmail.core()
    user = await core.user_id(authorization)
    result = await core.rpc('rc7_marketing_replies_for_owner', {'p_business':str(business),'p_user':user})
    return gmail.no_cache(owner_result(result, ('ok',)))


@router.post(ROOT+'/replies/{reply}/review')
async def review_marketing_reply(business: UUID, reply: UUID, body: ReplyReview, authorization: Auth=None):
    core = gmail.core()
    user = await core.user_id(authorization)
    result = await core.rpc('rc7_marketing_review_reply', {'p_business':str(business),'p_user':user,
        'p_inbound':str(reply),'p_action':body.action,'p_lead':str(body.lead_id) if body.lead_id else None})
    return gmail.no_cache(owner_result(result, ('ok',)))


@router.get(ROOT+'/campaigns/{campaign}/performance')
async def campaign_performance(business: UUID, campaign: UUID, authorization: Auth=None):
    core = gmail.core()
    user = await core.user_id(authorization)
    result = await core.rpc('rc7_campaign_performance',
                            {'p_business': str(business), 'p_campaign': str(campaign), 'p_user': user})
    if result.get('result') == 'forbidden':
        raise HTTPException(403, 'Business owner access required')
    if result.get('result') == 'missing':
        raise HTTPException(404, 'Campaign unavailable')
    if result.get('result') != 'ok':
        raise HTTPException(503, 'Campaign performance unavailable')
    return gmail.no_cache(result)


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
            domain = reply_domain(cfg)
            reply_to = {'reply_to': f'reply-{job["id"]}@{domain}'} if domain and cfg.get('resend_webhook_secret') else {}
            response = await client.post('https://api.resend.com/emails',
                headers={'Authorization':'Bearer '+cfg['resend_key'],'Idempotency-Key':'sagi-marketing/'+job['id']},
                json={**reply_to,'from':cfg['sender'],'to':[job['address']],'subject':job['title'],'text':'\n\n'.join(pieces),
                      'tags':[{'name':'sagi_job','value':job['id']}],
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
    if __package__: from . import config_center
    else: import config_center
    cfg_rt = await config_center.effective_config(strict=True)
    if cfg_rt.get('maintenance_mode') or not cfg_rt.get('config_available', True):
        return 'maintenance'
    accounts = settings()
    paths = routes(accounts)
    if not paths:
        return 'not_configured'
    rpc = gmail.core().rpc
    if rc7_dispatch_enabled():
        paths['_rc7_approved'] = True
        paths['_rc7_checked'] = True
    job = await rpc('marketing_claim', {'p_routes':paths})
    if job['result'] != 'send':
        return job['result']
    receipt = None
    if job.get('rc7_approved') is True:
        latest = routes(settings()) if rc7_dispatch_enabled() else {}
        if latest:
            latest.update(_rc7_approved=True,_rc7_checked=True)
        decision = await rpc('rc7_marketing_submit_once', {'p_business':job['business'],'p_job':job['id'],'p_routes':latest})
        if decision.get('result') != 'authorized':
            return 'processed'
    try:
        receipt = await submit(job, accounts[job['business']])
        state = 'accepted'
    except httpx.HTTPStatusError as error:
        state = 'rejected' if 400 <= error.response.status_code < 500 and error.response.status_code not in (408,409) else 'uncertain'
    except (httpx.HTTPError, KeyError, TypeError, ValueError, IndexError):
        state = 'uncertain'
    await rpc('marketing_finish', {'p_id':job['id'],'p_state':state,'p_provider':receipt})
    return 'processed'
