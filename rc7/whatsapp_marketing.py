"""Pure WhatsApp marketing preview. No network, queue writes, approval or dispatch.
All snapshots must be sourced by an authenticated tenant-bound server adapter.
Conservative product rules are not a substitute for current provider policy.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID
import json
import re
from .email_marketing import aware, valid_id


@dataclass(frozen=True)
class Account:
    business: UUID
    waba_id: str
    phone_id: str
    checked_at: datetime
    active: bool = False
    quality: str = 'UNKNOWN'
    available_recipients: int = 0
    policy_ready: bool = False


@dataclass(frozen=True)
class Template:
    business: UUID
    waba_id: str
    name: str
    language: str
    revision: str  # canonical hash of provider template definition
    checked_at: datetime
    category: str = 'MARKETING'
    status: str = 'UNKNOWN'
    quality: str = 'UNKNOWN'
    fields: tuple[str, ...] = ()  # positional body variables, in approved order
    header: str = 'NONE'
    supported_layout: bool = False  # adapter checked complete component schema


@dataclass(frozen=True)
class Media:
    business: UUID
    waba_id: str
    phone_id: str
    provider_id: str
    kind: str
    content_hash: str
    expires_at: datetime
    approved: bool = False


@dataclass(frozen=True)
class Contact:
    business: UUID
    id: UUID
    phone: str
    consent_at: datetime | None
    consent_evidence: str
    suppressed: bool = True
    policy_eligible: bool = False
    history_known: bool = False
    in_conversation: bool = True
    previous_promotion: bool = True  # same objective, any verified linked channel
    last_marketing_at: datetime | None = None
    customer_id: UUID | None = None  # verified unified identity only
    first_name: str = ''
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Campaign:
    business: UUID
    id: UUID
    objective_id: UUID
    scheduled_at: datetime
    budget_paise: int
    unit_paise: int  # trusted conservative ceiling, including applicable fees
    business_name: str
    tag: str | None = None
    cooldown_hours: int = 168


@dataclass(frozen=True)
class Recipient:
    id: UUID
    phone: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class Preview:
    state: str
    reason: str
    recipients: tuple[Recipient, ...] = ()
    estimated_paise: int = 0
    approval_digest: str = ''


def _fresh(value, now):
    return aware(value) and now-timedelta(minutes=15) <= value <= now


def _number(value):
    if not isinstance(value,str) or not re.fullmatch(r'\+?[1-9][0-9]{6,14}',value):
        raise ValueError('invalid phone')
    return value.removeprefix('+')


def _provider_id(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[0-9]{1,32}',value))


def _hash(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[a-f0-9]{64}',value))


def _text(value):
    if not isinstance(value,str) or not 0<len(value.strip())<=200 or any(ord(c)<32 or ord(c)==127 for c in value) or '{{' in value or '}}' in value:
        raise ValueError('invalid parameter')
    return value.strip()


def _eligible(c, p, now):
    return (valid_id(c.id) and (c.customer_id is None or valid_id(c.customer_id))
            and aware(c.consent_at) and c.consent_at<=now
            and isinstance(c.consent_evidence,str) and len(c.consent_evidence.strip())>=5
            and c.suppressed is False and c.policy_eligible is True and c.history_known is True
            and c.in_conversation is False and c.previous_promotion is False
            and (c.last_marketing_at is None or (aware(c.last_marketing_at)
                 and c.last_marketing_at <= now-timedelta(hours=p.cooldown_hours))))


def preview(p: Campaign, a: Account, t: Template, contacts: list[Contact], now: datetime, media: Media | None = None) -> Preview:
    def blocked(reason, cost=0): return Preview('blocked',reason,estimated_paise=cost)
    if not isinstance(p,Campaign) or not isinstance(a,Account) or not isinstance(t,Template) or not aware(now) or not all(valid_id(i) for i in (p.business,p.id,p.objective_id)) or a.business!=p.business or t.business!=p.business or t.waba_id!=a.waba_id:
        return blocked('invalid_scope')
    if not (_provider_id(a.waba_id) and _provider_id(a.phone_id) and a.active is True and a.policy_ready is True and a.quality=='GREEN' and _fresh(a.checked_at,now) and type(a.available_recipients) is int and a.available_recipients>0):
        return blocked('account_not_ready')
    if not (t.category=='MARKETING' and t.status=='APPROVED' and t.quality in ('GREEN','UNKNOWN') and _fresh(t.checked_at,now) and t.supported_layout is True and _hash(t.revision) and isinstance(t.name,str) and re.fullmatch(r'[a-z0-9_]{1,512}',t.name) and isinstance(t.language,str) and re.fullmatch(r'[a-z]{2,3}(?:_[A-Z]{2})?',t.language) and isinstance(t.fields,tuple) and len(t.fields)<=10 and all(f in ('first_name','business_name') for f in t.fields) and t.header in ('NONE','IMAGE','VIDEO','DOCUMENT')):
        return blocked('template_not_ready')
    if not aware(p.scheduled_at) or not now<=p.scheduled_at<=now+timedelta(days=365): return blocked('invalid_schedule')
    if type(p.budget_paise) is not int or type(p.unit_paise) is not int or not 0<p.unit_paise<=p.budget_paise<=10**12 or type(p.cooldown_hours) is not int or not 24<=p.cooldown_hours<=8760: return blocked('invalid_limits')
    if t.header=='NONE':
        if media is not None: return blocked('unexpected_media')
    elif not (isinstance(media,Media) and media.business==p.business and media.waba_id==a.waba_id and media.phone_id==a.phone_id and media.kind==t.header and _provider_id(media.provider_id) and _hash(media.content_hash) and media.approved is True and aware(media.expires_at) and media.expires_at>p.scheduled_at):
        return blocked('media_not_ready')
    if not isinstance(contacts,list) or len(contacts)>10000: return blocked('audience_input_limit')
    try:
        brand=_text(p.business_name)
        groups={}; identities={}; ids=set(); identity_blocked=set()
        for c in contacts:
            if not isinstance(c,Contact) or c.business!=p.business: return blocked('mixed_tenant_audience')
            if not valid_id(c.id) or c.id in ids: return blocked('contact_id_conflict')
            ids.add(c.id)
            if c.customer_id is not None:
                if not valid_id(c.customer_id): return blocked('invalid_identity')
                if not _eligible(c,p,now): identity_blocked.add(c.customer_id)
            try: phone=_number(c.phone)
            except ValueError: continue
            groups.setdefault(phone,[]).append(c)
            if c.customer_id is not None: identities.setdefault(phone,set()).add(c.customer_id)
        # Propagate conflicting or suppressed phone groups to linked identities.
        for phone, group in groups.items():
            linked=identities.get(phone,set())
            if len(linked)>1 or not all(_eligible(c,p,now) for c in group):
                identity_blocked.update(linked)
        selected=[]; seen=set()
        for phone,group in sorted(groups.items()):
            linked=identities.get(phone,set())
            if len(linked)>1 or not all(_eligible(c,p,now) for c in group): continue
            identity=next(iter(linked),None)
            if identity is not None and (identity in seen or identity in identity_blocked): continue
            choices=[c for c in group if p.tag is None or p.tag in c.tags]
            if not choices: continue
            c=min(choices,key=lambda c:c.id.int)
            values=tuple(_text(c.first_name) if field=='first_name' else brand for field in t.fields)
            selected.append(Recipient(c.id,phone,values))
            if identity is not None: seen.add(identity)
        if not selected: return blocked('no_eligible_contacts')
        if len(selected)>min(1000,a.available_recipients): return blocked('capacity_exceeded')
        cost=len(selected)*p.unit_paise
        if cost>p.budget_paise: return blocked('budget_exceeded',cost)
        snapshot=[str(p.business),str(p.id),str(p.objective_id),a.waba_id,a.phone_id,t.name,t.language,t.revision,t.fields,t.header,p.scheduled_at.isoformat(),p.budget_paise,p.unit_paise,p.cooldown_hours,p.tag,brand,None if media is None else [media.provider_id,media.kind,media.content_hash],[(str(r.id),r.phone,r.values) for r in selected]]
        digest=sha256(json.dumps(snapshot,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
        return Preview('review','approval_required',tuple(selected),cost,digest)
    except (ValueError,TypeError,AttributeError): return blocked('invalid_contact_or_content')


def payload(recipient: Recipient, template: Template, media: Media | None = None) -> dict:
    """Serialize preview only. Must never be used as an authorization to send.
    Caller must rebuild from current validated approved snapshot at dispatch.
    Supports positional body fields and optional media header only.
    """
    if not isinstance(recipient,Recipient) or len(recipient.values)!=len(template.fields) or template.supported_layout is not True:
        raise ValueError('unsupported layout')
    components=[]
    if template.header!='NONE':
        if media is None or media.kind!=template.header: raise ValueError('missing media')
        kind=media.kind.lower()
        components.append({'type':'header','parameters':[{'type':kind,kind:{'id':media.provider_id}}]})
    elif media is not None: raise ValueError('unexpected media')
    if recipient.values: components.append({'type':'body','parameters':[{'type':'text','text':_text(v)} for v in recipient.values]})
    return {'messaging_product':'whatsapp','recipient_type':'individual','to':_number(recipient.phone),'type':'template','template':{'name':template.name,'language':{'code':template.language},'components':components}}
