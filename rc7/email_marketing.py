"""Opt-in campaign preview and MIME preparation. No delivery or provider credentials.
Inputs must come from authenticated, tenant-bound backend records, not mobile claims.
A preview/ready result never authorizes a send or reserves money.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.policy import SMTP
from html import escape
from hashlib import sha256
import json
import re
from uuid import UUID
from urllib.parse import urlsplit

_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}")
_FIELDS = re.compile(r'\{\{([a-z_]+)\}\}')


def address(value: str) -> str:
    if not isinstance(value, str) or len(value)>254 or not _EMAIL.fullmatch(value):
        raise ValueError('invalid address')
    local, domain = value.rsplit('@', 1)
    if len(local)>64 or local.startswith('.') or local.endswith('.') or '..' in value or any(not p or len(p)>63 or p.startswith('-') or p.endswith('-') for p in domain.split('.')):
        raise ValueError('invalid address')
    return local+'@'+domain.lower()


def valid_id(value):
    return isinstance(value, UUID) and value.int != 0


def aware(value):
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


@dataclass(frozen=True)
class Contact:
    business: UUID
    id: UUID
    email: str
    optout_token: UUID
    consent_at: datetime | None
    consent_evidence: str
    suppressed: bool = True
    name: str = ''
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Sender:
    business: UUID
    email: str
    name: str
    postal_address: str
    dedicated_route: bool = False
    domain_verified: bool = False
    spf: bool = False
    dkim: bool = False
    dmarc_aligned: bool = False
    unsubscribe_ready: bool = False
    health_fresh: bool = False
    reputation_ok: bool = False


@dataclass(frozen=True)
class Campaign:
    business: UUID
    id: UUID
    subject: str
    body: str
    scheduled_at: datetime
    budget_paise: int
    unit_paise: int
    tag: str | None = None


@dataclass(frozen=True)
class Preview:
    state: str
    reason: str
    recipients: tuple[UUID, ...] = ()
    estimated_paise: int = 0
    approval_digest: str = ''


def _render(template, contact, sender, *, header=False):
    if not isinstance(template,str) or not template.strip() or len(template)>(200 if header else 20000):
        raise ValueError('invalid content')
    values={'first_name': contact.name.strip().split()[0] if contact.name.strip() else 'there', 'business_name': sender.name}
    def replace(m):
        if m.group(1) not in values:
            raise ValueError('unknown field')
        return values[m.group(1)]
    result = _FIELDS.sub(replace,template)
    if '{{' in result or '}}' in result or '\x00' in result or (header and any(ord(c)<32 or ord(c)==127 for c in result)):
        raise ValueError('invalid rendered content')
    if len(result)>(200 if header else 20000):
        raise ValueError('content too long')
    return result


def _eligible(c, business, now):
    return (isinstance(c,Contact) and c.business==business and valid_id(c.id) and valid_id(c.optout_token)
            and c.suppressed is False and aware(c.consent_at) and c.consent_at<=now
            and isinstance(c.consent_evidence,str) and len(c.consent_evidence.strip())>=5)


def preview(campaign: Campaign, sender: Sender, contacts: list[Contact], now: datetime) -> Preview:
    if not isinstance(campaign,Campaign) or not isinstance(sender,Sender) or not aware(now) or not valid_id(campaign.business) or not valid_id(campaign.id) or sender.business!=campaign.business:
        return Preview('blocked','invalid_scope')
    if not all(x is True for x in (sender.dedicated_route,sender.domain_verified,sender.spf,sender.dkim,sender.dmarc_aligned,sender.unsubscribe_ready,sender.health_fresh,sender.reputation_ok)):
        return Preview('blocked','sender_not_ready')
    if not aware(campaign.scheduled_at) or not now<=campaign.scheduled_at<=now+timedelta(days=365):
        return Preview('blocked','invalid_schedule')
    if type(campaign.budget_paise) is not int or type(campaign.unit_paise) is not int or not 0<campaign.budget_paise<=10**12 or not 0<campaign.unit_paise<=campaign.budget_paise:
        return Preview('blocked','invalid_budget')
    if len(contacts)>10000:
        return Preview('blocked','audience_input_limit')
    try:
        address(sender.email)
        if not sender.name.strip() or not sender.postal_address.strip() or any(ord(c)<32 or ord(c)==127 for c in sender.name):
            raise ValueError('sender')
        # Case-insensitive dedup is conservative: never guess mailbox alias equivalence.
        # If any same-address record is suppressed or lacks consent, exclude that address.
        groups={}
        for c in contacts:
            if not isinstance(c,Contact) or c.business!=campaign.business:
                return Preview('blocked','mixed_tenant_audience')
            try: key=address(c.email).casefold()
            except ValueError: continue
            groups.setdefault(key,[]).append(c)
        selected=[]
        for key, group in sorted(groups.items()):
            if not all(_eligible(c,campaign.business,now) for c in group): continue
            options=[c for c in group if campaign.tag is None or campaign.tag in c.tags]
            if not options: continue
            c=min(options,key=lambda c:c.id.int)
            selected.append((str(c.id),address(c.email),str(c.optout_token),_render(campaign.subject,c,sender,header=True),_render(campaign.body,c,sender)))
        if not selected: return Preview('blocked','no_eligible_contacts')
        if len(selected)>1000 or len({r[0] for r in selected})!=len(selected): return Preview('blocked','audience_limit_or_conflict')
        cost=len(selected)*campaign.unit_paise
        if cost>campaign.budget_paise: return Preview('blocked','budget_exceeded',estimated_paise=cost)
        snapshot=[str(campaign.business),str(campaign.id),address(sender.email),sender.name,sender.postal_address,campaign.scheduled_at.isoformat(),campaign.budget_paise,campaign.unit_paise,campaign.tag,selected]
        digest=sha256(json.dumps(snapshot,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
        return Preview('review','approval_required',tuple(UUID(r[0]) for r in selected),cost,digest)
    except (ValueError,TypeError,AttributeError):
        return Preview('blocked','invalid_content_or_sender')


def _unsubscribe_url(origin, token, path):
    if not isinstance(origin,str) or not valid_id(token) or any(ord(c)<33 or ord(c)>126 for c in origin):
        raise ValueError('invalid unsubscribe origin')
    u=urlsplit(origin)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('','/') or not re.fullmatch(r'[A-Za-z0-9.-]+',u.hostname) or u.port not in (None,443):
        raise ValueError('invalid unsubscribe origin')
    return origin.rstrip('/')+path+str(token)


def prepare_message(campaign: Campaign,sender: Sender,contact: Contact,now: datetime,*, unsubscribe_origin: str) -> EmailMessage:
    """Render a single eligible contact's MIME preview. No approval or send authorization.
    origin is trusted server configuration, not tenant/user supplied. POST and human
    unsubscribe routes must be implemented and tested before sender readiness is true.
    """
    p=preview(campaign,sender,[contact],now)
    if p.state!='review': raise ValueError(p.reason)
    one_click=_unsubscribe_url(unsubscribe_origin,contact.optout_token,'/marketing/unsubscribe/one-click/')
    human=_unsubscribe_url(unsubscribe_origin,contact.optout_token,'/marketing/unsubscribe/')
    subject=_render(campaign.subject,contact,sender,header=True)
    body=_render(campaign.body,contact,sender)
    msg=EmailMessage(policy=SMTP)
    from email.headerregistry import Address
    msg['From']=Address(display_name=sender.name,addr_spec=address(sender.email))
    msg['To']=address(contact.email)
    msg['Subject']=subject
    msg['List-Unsubscribe']='<'+one_click+'>'
    msg['List-Unsubscribe-Post']='List-Unsubscribe=One-Click'
    msg.set_content(body+'\n\n'+sender.name+'\n'+sender.postal_address+'\nUnsubscribe: '+human)
    msg.add_alternative('<html><body><p>'+escape(body).replace('\n','<br>')+'</p><hr><p>'+escape(sender.name)+'<br>'+escape(sender.postal_address).replace('\n','<br>')+'</p><p><a href="'+escape(human,quote=True)+'">Unsubscribe</a></p></body></html>',subtype='html')
    return msg
