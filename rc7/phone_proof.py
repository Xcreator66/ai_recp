"""Phone-only consent with a customer-opened invitation and a metered, single-use OTP."""
import hashlib
import os
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError

if '.' in __package__:
    from .. import contact_verification, gmail, phone_verification, rc7_api
else:
    import contact_verification, gmail, phone_verification, rc7_api

router = APIRouter()
PUBLIC = '/public/phone-opt-in'
HEADERS = {'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
           'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY'}
PAGE = Path(__file__).resolve().parents[1] / 'public_assets' / 'phone_opt_in.html'


def enabled():
    return os.getenv('ENABLE_RC7_PHONE_PROOF', '').lower() == 'true'


class Token(BaseModel):
    model_config = ConfigDict(extra='forbid')
    token: str = Field(pattern=r'^[A-Za-z0-9_-]{43}$')


class Challenge(Token):
    phone: str = Field(min_length=10, max_length=32)
    consent: StrictBool
    retry: StrictBool = False


class Confirm(Token):
    code: str = Field(pattern=r'^[0-9]{8}$')


async def read(request, model):
    if not enabled():
        raise HTTPException(404, 'Verification unavailable')
    if request.headers.get('content-type', '').split(';')[0].strip().lower() != 'application/json':
        raise HTTPException(415, 'JSON required')
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 1024:
            raise HTTPException(413, 'Request too large')
        raw.extend(chunk)
    try:
        return model.model_validate_json(bytes(raw))
    except ValidationError:
        raise HTTPException(422, 'Invalid verification request') from None


def digest(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def secret():
    key = os.getenv('VERIFICATION_HMAC_SECRET', '')
    if len(key) < 43:
        raise HTTPException(503, 'Verification unavailable')
    return key


def code_hash(token, code):
    return contact_verification.digest(secret(), f'rc7-phone-consent-v1:{token}:{code}')


@router.post('/workspaces/{business}/rc7/leads/{lead}/phone-verification-link')
async def invite(business: UUID, lead: UUID, authorization: rc7_api.Auth=None):
    if not enabled() or not rc7_api.phone_only_intake_enabled():
        raise HTTPException(404, 'Verification unavailable')
    origin = os.getenv('VOICE_PUBLIC_ORIGIN', '').rstrip('/')
    url = urlsplit(origin)
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.path or url.query or url.fragment:
        raise HTTPException(503, 'Verification origin unavailable')
    token = secrets.token_urlsafe(32)
    result = await rc7_api.call(business, authorization, 'rc7_phone_invite', ('ok', 'blocked'),
                                p_lead=str(lead), p_token_hash=digest(token))
    if result['result'] == 'blocked':
        raise HTTPException(429, 'Verification invitation limit reached')
    return gmail.no_cache({'url': origin + PUBLIC + '#' + token})


@router.get(PUBLIC)
async def page():
    if not enabled():
        raise HTTPException(404, 'Verification unavailable')
    nonce = secrets.token_urlsafe(24)
    html = PAGE.read_text(encoding='utf-8').replace('NONCE_PLACEHOLDER', nonce)
    policy = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
              "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    return HTMLResponse(html, headers={**HEADERS, 'Content-Security-Policy': policy})


@router.post(PUBLIC + '/info')
async def info(request: Request):
    body = await read(request, Token)
    row = await gmail.core().rpc('rc7_phone_invite_info', {'p_token_hash': digest(body.token)})
    if row.get('result') != 'ok' or not isinstance(row.get('business_name'), str):
        raise HTTPException(404, 'This invitation has expired or is unavailable')
    return gmail.no_cache({'business_name': row['business_name']})


@router.post(PUBLIC + '/start')
async def start(request: Request):
    body = await read(request, Challenge)
    if body.consent is not True:
        raise HTTPException(422, 'Consent is required to start verification')
    if os.getenv('ENABLE_USAGE_GUARD', '').lower() != 'true':
        raise HTTPException(503, 'Verification unavailable')
    config = phone_verification.sms_config(secret())
    code = f'{secrets.randbelow(100_000_000):08d}'
    row = await gmail.core().rpc('rc7_phone_challenge', {
        'p_token_hash': digest(body.token), 'p_phone': body.phone, 'p_code_hash': code_hash(body.token, code),
        'p_retry': body.retry})
    if row.get('result') != 'reserved' or not re.fullmatch(r'\+91[6-9][0-9]{9}', row.get('phone') or ''):
        raise HTTPException(409, 'A code could not be requested. Use an existing code or contact the business.')
    # Acceptance may be uncertain. The reservation and challenge survive either outcome.
    try:
        if await phone_verification.send_code(config, row['phone'], code):
            await gmail.core().rpc('commercial_record_unit', {
                'p_business': row['business_id'], 'p_kind': 'sms', 'p_source': row['source_id']})
    except (HTTPException, httpx.HTTPError, ValueError, TypeError):
        pass
    return gmail.no_cache({'result': 'requested'})


@router.post(PUBLIC + '/confirm')
async def confirm(request: Request):
    body = await read(request, Confirm)
    row = await gmail.core().rpc('rc7_phone_confirm_challenge', {
        'p_token_hash': digest(body.token), 'p_code_hash': code_hash(body.token, body.code)})
    if row.get('result') != 'verified':
        raise HTTPException(400, 'The code is incorrect, expired or already used')
    return gmail.no_cache({'result': 'verified'})

