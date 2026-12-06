"""Staged owner-facing APIs. Approval can enqueue jobs; only the worker can send."""
import os
import re
from typing import Annotated, Literal
from uuid import UUID
from dataclasses import asdict
from datetime import datetime
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator
if __package__:
    from . import gmail, marketing
    from .rc7.phone_first import interpret_preflight
else:
    import gmail, marketing
    from rc7.phone_first import interpret_preflight

router = APIRouter(prefix='/workspaces/{business}/rc7')
Auth = Annotated[str | None, Header()]
Channel = Literal['email', 'phone', 'whatsapp']
MarketingChannel = Literal['email', 'whatsapp']

class Input(BaseModel):
    model_config = ConfigDict(extra='forbid')

class Preferences(Input):
    channel_order: list[Channel] = Field(min_length=1,max_length=3)
    @model_validator(mode='after')
    def unique(self):
        if len(set(self.channel_order)) != len(self.channel_order):
            raise ValueError('Channels must be unique')
        return self

class MarketingPreview(Input):
    channels: list[MarketingChannel] = Field(min_length=1,max_length=2)
    budget_paise: int = Field(strict=True,ge=0,le=100_000_000_000)
    @model_validator(mode='after')
    def unique(self):
        if len(set(self.channels)) != len(self.channels):
            raise ValueError('Channels must be unique')
        return self


def enabled():
    return os.getenv('ENABLE_RC7_REVIEW','').lower() == 'true'

async def call(business, authorization, function, expected, **params):
    if not enabled():
        raise HTTPException(404, 'RC7 review is not enabled')
    m = gmail.core()
    user = await m.user_id(authorization)
    result = await m.rpc(function, {'p_user':user,'p_business':str(business),**params})
    if not isinstance(result,dict):
        raise HTTPException(503,'RC7 database response unavailable')
    code = result.get('result')
    if code == 'forbidden': raise HTTPException(403,'Owner access required')
    if code == 'lead_unavailable': raise HTTPException(404,'Lead unavailable')
    if code in ('invalid','invalid_order'): raise HTTPException(422,'Invalid request')
    if code not in expected: raise HTTPException(503,'RC7 review unavailable')
    return result

@router.get('/preferences')
async def preferences(business: UUID, authorization: Auth=None):
    result=await call(business,authorization,'rc7_preferences',('ok',),p_order=None)
    return gmail.no_cache({**result,'execution_mode':'rc6_unchanged','dispatch_enabled':False})

@router.put('/preferences')
async def save_preferences(business: UUID, body: Preferences, authorization: Auth=None):
    result=await call(business,authorization,'rc7_preferences',('ok',),p_order=body.channel_order)
    return gmail.no_cache({**result,'execution_mode':'rc6_unchanged','dispatch_enabled':False})

@router.post('/marketing/preview')
async def marketing_preview(business: UUID, body: MarketingPreview, authorization: Auth=None):
    result=await call(business,authorization,'rc7_marketing_preview',('preview',),p_channels=body.channels,p_budget_paise=body.budget_paise)
    return gmail.no_cache({**result,'can_dispatch':False})

@router.get('/leads/{lead}/phone-review')
async def phone_review(business: UUID,lead: UUID, authorization: Auth=None):
    result=await call(business,authorization,'rc7_phone_first_preflight',('ok',),p_lead=str(lead))
    return gmail.no_cache(asdict(interpret_preflight(result)))

@router.get('/leads/{lead}/conversation')
async def conversation(business: UUID,lead: UUID, authorization: Auth=None):
    result=await call(business,authorization,'rc7_conversation_context',('ok','unlinked_lead'),p_lead=str(lead))
    return gmail.no_cache({**result,'history_complete':False,'dispatch_enabled':False})

@router.post('/leads/{lead}/conversation/initialize')
async def initialize(business: UUID,lead: UUID, authorization: Auth=None):
    # Self-anchor only. Never accept a client assertion that two identities match.
    result=await call(business,authorization,'rc7_link_customer',('ok','conflict_review_required'),p_lead=str(lead),p_anchor=str(lead),p_confirmed=False)
    if result['result']!='ok': raise HTTPException(409,'Existing customer link requires review')
    return gmail.no_cache({**result,'dispatch_enabled':False})


class IdentityReview(Input):
    candidate_id: UUID
    review_key: str = Field(pattern=r'^[0-9a-f]{64}$')


@router.get('/leads/{lead}/identity-review')
async def get_identity_review(business: UUID, lead: UUID, authorization: Auth=None):
    result = await call(business, authorization, 'rc7_identity_review', ('ok',),
        p_lead=str(lead), p_candidate=None, p_review_key=None)
    return gmail.no_cache({**result, 'dispatch_enabled': False, 'review_is_not_call_authorization': True})


@router.post('/leads/{lead}/identity-review')
async def post_identity_review(business: UUID, lead: UUID, body: IdentityReview, authorization: Auth=None):
    result = await call(business, authorization, 'rc7_identity_review', ('linked', 'review_changed'),
        p_lead=str(lead), p_candidate=str(body.candidate_id), p_review_key=body.review_key)
    return gmail.no_cache({**result, 'dispatch_enabled': False, 'review_is_not_call_authorization': True})


class CampaignReview(Input):
    asset_id: UUID
    channel: MarketingChannel
    scheduled_at: datetime
    budget_paise: int = Field(strict=True,ge=1,le=100_000_000_000)
    @model_validator(mode='after')
    def timezone_required(self):
        if self.scheduled_at.tzinfo is None or self.scheduled_at.utcoffset() is None:
            raise ValueError('Scheduled time must include timezone')
        return self

class CampaignApproval(CampaignReview):
    approval: str = Field(pattern=r'^[0-9a-f]{64}$')

async def campaign(business, body, authorization, approval=None):
    if not marketing.rc7_scheduling_enabled():
        raise HTTPException(404,'RC7 campaign scheduling is not enabled')
    # Owner-scoped existing RC6 status; never accept a sender/route from the client.
    state=await marketing.manage(business,authorization,'status')
    material=next((a for a in state.get('assets',[]) if a.get('id')==str(body.asset_id)),None)
    if not material: raise HTTPException(404,'Material unavailable')
    route='email' if body.channel=='email' else 'whatsapp_'+material['kind']
    route_ready=route in marketing.routes(marketing.settings()).get(str(business),{})
    if approval is not None and not route_ready:
        raise HTTPException(409,'Sender route unavailable')
    allowed=('preview','scheduled','approval_stale','blocked','schedule_conflict','invalid_time','missing','pricing_unavailable','audience_unavailable')
    result=await call(business,authorization,'rc7_campaign_review',allowed,p_asset=str(body.asset_id),p_channel=body.channel,p_scheduled_at=body.scheduled_at.isoformat(),p_budget_paise=body.budget_paise,p_approval=approval)
    code=result['result']
    if code not in ('preview','scheduled'):
        messages={'approval_stale':'Audience, price or material changed. Review again.', 'blocked':'Campaign budget or commercial eligibility blocked approval.', 'schedule_conflict':'An existing schedule conflicts with this approval.', 'invalid_time':'Choose a future time within one year.', 'missing':'Material unavailable.', 'pricing_unavailable':'Campaign price ceiling not configured.', 'audience_unavailable':'An eligible audience of 1–1000 records is required.'}
        raise HTTPException(409,messages.get(code,'Campaign review unavailable'))
    if code=='preview':
        result={**result,'can_schedule':result.get('can_schedule') is True and route_ready,'route_ready':route_ready}
    return gmail.no_cache({**result,'external_actions':False,'worker_enabled':marketing.rc7_dispatch_enabled()})

@router.post('/marketing/campaign-review')
async def review_campaign(business: UUID,body: CampaignReview,authorization: Auth=None):
    return await campaign(business,body,authorization)

@router.post('/marketing/campaign-approve')
async def approve_campaign(business: UUID,body: CampaignApproval,authorization: Auth=None):
    if __package__: from . import config_center
    else: import config_center
    cfg_rt = await config_center.effective_config(strict=True)
    if cfg_rt.get('maintenance_mode') or not cfg_rt.get('config_available', True):
        raise HTTPException(503, 'Platform is in maintenance mode; campaign approvals are paused')
    return await campaign(business,body,authorization,body.approval)


class OwnerIntake(Input):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    request_id: UUID
    name: str = Field(min_length=1, max_length=120)
    subject: str = Field(min_length=1, max_length=200)
    enquiry: str = Field(min_length=1, max_length=8000)

    @field_validator('name','subject','enquiry')
    @classmethod
    def safe_text(cls, value):
        if any(ord(c)<32 and c not in '\n\r\t' for c in value):
            raise ValueError('Invalid text')
        return value

    @model_validator(mode='after')
    def valid_request(self):
        if not self.request_id.int: raise ValueError('Nonzero request ID required')
        return self


class PhoneOnlyIntake(OwnerIntake):
    phone: str = Field(min_length=1, max_length=32)

    @field_validator('phone')
    @classmethod
    def normalize_phone(cls, value):
        n = re.sub(r'[ ()-]', '', value)
        if re.fullmatch(r'[6-9][0-9]{9}', n): n = '+91' + n
        elif re.fullmatch(r'91[6-9][0-9]{9}', n): n = '+' + n
        elif re.fullmatch(r'0[6-9][0-9]{9}', n): n = '+91' + n[1:]
        if not re.fullmatch(r'\+91[6-9][0-9]{9}', n):
            raise ValueError('Enter a supported Indian mobile number')
        return n


class EmailOnlyIntake(OwnerIntake):
    email: EmailStr = Field(max_length=254)


def email_only_intake_enabled():
    return enabled() and os.getenv('ENABLE_RC7_EMAIL_ONLY_INTAKE', '').lower() == 'true'


@router.post('/leads/email-only')
async def email_only_intake(business: UUID, body: EmailOnlyIntake, authorization: Auth=None):
    if not email_only_intake_enabled():
        raise HTTPException(404, 'Email customer intake is unavailable')
    result = await call(business, authorization, 'rc7_email_only_intake', ('accepted','duplicate','conflict'),
                        p_request=str(body.request_id), p_name=body.name, p_email=body.email.lower(),
                        p_subject=body.subject, p_enquiry=body.enquiry)
    if result['result'] == 'conflict':
        raise HTTPException(409, 'Request ID already used for different details')
    try:
        lead = UUID(str(result['lead_id']))
        if not lead.int:
            raise ValueError()
    except (KeyError, ValueError):
        raise HTTPException(503, 'Customer receipt unavailable')
    return gmail.no_cache(dict(result=result['result'], lead_id=str(lead), state='held', external_actions=False))


def phone_only_intake_enabled():
    return enabled() and os.getenv('ENABLE_RC7_PHONE_ONLY_INTAKE','').lower() == 'true'


def phone_planning_enabled():
    return enabled() and os.getenv('ENABLE_RC7_PHONE_PLANNING', '').lower() == 'true'


class PhoneAutomation(Input):
    enabled: bool = Field(strict=True)


class PhonePlan(Input):
    action: Literal['schedule', 'cancel']


async def phone_settings(business, authorization, value):
    if not phone_planning_enabled():
        raise HTTPException(404, 'Phone planning is unavailable')
    result = await call(business, authorization, 'rc7_phone_settings', ('ok', 'blocked'), p_enabled=value)
    if result['result'] == 'blocked':
        raise HTTPException(409, 'Review the business knowledge, approved phone line and automation settings')
    if type(result.get('enabled')) is not bool:
        raise HTTPException(503, 'Phone settings unavailable')
    return gmail.no_cache({'result': 'ok', 'enabled': result['enabled']})


@router.get('/phone-automation')
async def get_phone_settings(business: UUID, authorization: Auth=None):
    return await phone_settings(business, authorization, None)


@router.put('/phone-automation')
async def save_phone_settings(business: UUID, body: PhoneAutomation, authorization: Auth=None):
    return await phone_settings(business, authorization, body.enabled)


@router.post('/leads/{lead}/phone-plan')
async def set_phone_plan(business: UUID, lead: UUID, body: PhonePlan, authorization: Auth=None):
    if not phone_planning_enabled():
        raise HTTPException(404, 'Phone planning is unavailable')
    if body.action == 'schedule':
        if __package__: from . import config_center
        else: import config_center
        cfg_rt = await config_center.effective_config(strict=True)
        if cfg_rt.get('maintenance_mode') or not cfg_rt.get('config_available', True):
            raise HTTPException(503, 'Platform is in maintenance mode; scheduling new calls is paused')
    result = await call(business, authorization, 'rc7_phone_plan',
                        ('scheduled', 'already_scheduled', 'cancelled', 'blocked'),
                        p_lead=str(lead), p_action=body.action)
    return gmail.no_cache({'result': result['result'], 'lead_id': str(lead)})


@router.get('/leads/{lead}/phone-plan')
async def get_phone_plan(business: UUID, lead: UUID, authorization: Auth=None):
    if not phone_planning_enabled():
        raise HTTPException(404, 'Phone planning is unavailable')
    result = await call(business, authorization, 'rc7_phone_plan', ('ok',),
                        p_lead=str(lead), p_action='status')
    return gmail.no_cache(result)


@router.post('/leads/phone-only')
async def phone_only_intake(business: UUID, body: PhoneOnlyIntake, authorization: Auth=None):
    """Create a held real lead, not customer consent, a provider job, or a charge."""
    if not phone_only_intake_enabled():
        raise HTTPException(404, 'Phone-only intake is not enabled')
    result = await call(business,authorization,'rc7_phone_only_intake',('accepted','duplicate','conflict'),
        p_request=str(body.request_id),p_name=body.name,p_phone=body.phone,p_subject=body.subject,p_enquiry=body.enquiry)
    if result['result']=='conflict': raise HTTPException(409,'Request ID already used for different details')
    try:
        lead_id = UUID(str(result['lead_id']))
        if not lead_id.int: raise ValueError('Invalid lead ID')
    except (KeyError,ValueError,TypeError): raise HTTPException(503,'Phone-only intake receipt unavailable')
    return gmail.no_cache({'result':result['result'],'lead_id':str(lead_id),'state':'held',
        'email':None,'dispatch_enabled':False,'external_actions':False})


@router.post('/leads/{lead}/verified-review-release')
async def verified_review_release(business: UUID, lead: UUID, authorization: Auth=None):
    """Owner may request review of existing server-held proof, never supply proof.

    Migration 41 checks the proof, tenant, consent and suppression atomically.
    This endpoint does not release the legacy automation pause or initiate a call.
    """
    if not phone_only_intake_enabled():
        raise HTTPException(404, 'Phone-only review is not enabled')
    result = await call(business, authorization, 'rc7_phone_only_verified_release',
        ('verified_reviewed','already_reviewed','verification_required','blocked'), p_lead=str(lead))
    state = result['result']
    if state in ('verified_reviewed','already_reviewed') and result.get('dispatch_enabled') is not False:
        raise HTTPException(503, 'Review receipt unavailable')
    return gmail.no_cache({'result':state,'lead_id':str(lead),'dispatch_enabled':False,
        'external_actions':False,'legacy_automation_paused':True,
        'review_is_not_call_authorization':True})


def _usage_period(summary, period):
    fields = {key: summary.get(f'{period}_{column}_paise') for key,column in (
        ('effective','reserved'), ('finalized','finalized'), ('pending','pending'), ('owner_limit','limit'))}
    if any(type(v) is not int or v < 0 for v in fields.values()):
        raise HTTPException(503, 'Verified spending breakdown unavailable; migration 41 required')
    if fields['effective'] != fields['pending'] + fields['finalized']:
        raise HTTPException(503, 'Inconsistent spending breakdown; refresh or contact support')
    return {**{k+'_paise':v for k,v in fields.items()},
            'owner_limit_remaining_paise':max(0,fields['owner_limit']-fields['effective'])}


@router.get('/usage')
async def usage(business: UUID, authorization: Auth=None):
    """Read-only, no provider calls. Exposure is not the provider bill or an invoice."""
    result = await call(business, authorization, 'commercial_summary', ('ok',))
    if result.get('monthly_unpriced_count'):
        raise HTTPException(503, 'A current reservation has an unknown amount. Spending totals are under review.')
    day, month = _usage_period(result,'daily'), _usage_period(result,'monthly')
    if any(day[k] > month[k] for k in ('effective_paise','pending_paise','finalized_paise','owner_limit_paise')):
        raise HTTPException(503, 'Inconsistent spending periods')
    items = result.get('usage')
    if not isinstance(items,list) or any(not isinstance(item,dict) for item in items):
        raise HTTPException(503, 'Usage breakdown unavailable')
    # These are existing commercial_usage aggregates by billing kind, excluding
    # invoice/rental charges. Do not synthesize totals from incomplete records.
    return gmail.no_cache({'result':'ok', 'subscription':result.get('status'),
        'daily':day, 'monthly':month, 'monthly_usage':items,
        'customer_rates':result.get('rates'), 'message_rates':result.get('message_rates'),
        'platform_paise':result.get('platform_paise'), 'budget_alert':result.get('budget_alert'),
        'period_timezone':'Asia/Kolkata','retrieved_at':datetime.now().astimezone().isoformat(),
        'basis':'reservation_period_customer_exposure',
        'remaining_is_owner_limit_only':True,'provider_costs_reconciled':False,
        'historical_unresolved_exposure_included':False,
        **{key:result[key] for key in ('prior_month_pending_count','prior_month_pending_known_paise','prior_month_unpriced_count') if key in result},
        'is_invoice':False})
