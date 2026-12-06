"""WhatsApp Cloud API boundary. No network calls, secrets or autonomous dispatch.

Store must bind WABA + phone ID to a current tenant, persist encrypted content,
apply suppression before acknowledgement, deduplicate and reconcile receipts.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Protocol
from uuid import UUID
import hashlib
import hmac
import json
import re

MAX_BODY = 1024 * 1024
MAX_EVENTS = 1000
ID = re.compile(r'[A-Za-z0-9_.=+/-]{1,512}')
PHONE = re.compile(r'[1-9][0-9]{6,14}')
NUMERIC = re.compile(r'[0-9]{1,32}')
STOP_WORDS = {'stop', 'unsubscribe', 'opt out', 'opt-out', 'stop messaging', 'stop sending messages', 'stop all messages'}

class InvalidWebhook(ValueError):
    pass


def challenge(mode: str, token: str, value: str, expected: str) -> str | None:
    if (mode == 'subscribe' and isinstance(token, str) and isinstance(expected, str)
        and expected and isinstance(value, str) and re.fullmatch(r'[0-9]{1,64}', value)
        and hmac.compare_digest(token.encode(), expected.encode())):
        return value
    return None


def verify(raw: bytes, signature: str, secret: bytes) -> bool:
    if (not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BODY
        or not isinstance(secret, bytes) or not secret
        or not isinstance(signature, str) or not re.fullmatch(r'sha256=[0-9a-f]{64}', signature)):
        return False
    return hmac.compare_digest(signature[7:], hmac.new(secret, raw, hashlib.sha256).hexdigest())

@dataclass(frozen=True)
class Event:
    waba: str
    phone_id: str
    message_id: str
    kind: str
    timestamp: int
    customer: str = field(repr=False)
    text: str | None = field(default=None, repr=False)
    status: str | None = None
    optout_candidate: bool = False
    contact_name: str | None = field(default=None, repr=False)

    @property
    def key(self) -> tuple[str, ...]:
        # Receipt events are distinct from inbound messages. Store additionally
        # checks conflicting replays, recipient binding and out-of-order receipts.
        return (self.waba, self.phone_id, self.kind, self.message_id, self.status or '')


def _str(v, pattern):
    if not isinstance(v, str) or not pattern.fullmatch(v):
        raise InvalidWebhook('invalid identifier')
    return v


def _dict(v):
    if not isinstance(v, dict):
        raise InvalidWebhook('invalid object')
    return v


def _list(v):
    if not isinstance(v, list) or len(v) > MAX_EVENTS:
        raise InvalidWebhook('invalid array')
    return v


def _timestamp(v):
    if not isinstance(v, str) or not re.fullmatch(r'[0-9]{1,10}', v):
        raise InvalidWebhook('invalid timestamp')
    return int(v)


def parse(raw: bytes, signature: str, secret: bytes) -> tuple[Event, ...]:
    if not verify(raw, signature, secret):
        raise InvalidWebhook('signature or body invalid')
    try:
        root = _dict(json.loads(raw))
    except (ValueError, RecursionError) as exc:
        raise InvalidWebhook('invalid JSON') from exc
    if root.get('object') != 'whatsapp_business_account':
        raise InvalidWebhook('unexpected object')
    events = []
    for entry in _list(root.get('entry')):
        entry = _dict(entry)
        waba = _str(entry.get('id'), NUMERIC)
        for change in _list(entry.get('changes')):
            change = _dict(change)
            if change.get('field') != 'messages':
                # Account/template updates belong to a separate management handler.
                continue
            value = _dict(change.get('value'))
            if value.get('messaging_product') != 'whatsapp':
                raise InvalidWebhook('wrong messaging product')
            phone = _str(_dict(value.get('metadata')).get('phone_number_id'), NUMERIC)
            contact_names: dict[str, str] = {}
            for contact in _list(value.get('contacts', [])):
                if isinstance(contact, dict):
                    wa_id = contact.get('wa_id')
                    prof = contact.get('profile')
                    cname = prof.get('name') if isinstance(prof, dict) else None
                    if isinstance(wa_id, str) and isinstance(cname, str) and cname.strip():
                        contact_names[wa_id] = cname.strip()[:120]
            for msg in _list(value.get('messages', [])):
                msg = _dict(msg)
                customer = _str(msg.get('from'), PHONE)
                mid = _str(msg.get('id'), ID)
                ts = _timestamp(msg.get('timestamp'))
                typ = msg.get('type')
                body = None
                if typ == 'text':
                    body = _dict(msg.get('text')).get('body')
                    if not isinstance(body, str) or not 1 <= len(body) <= 4096:
                        raise InvalidWebhook('invalid message text')
                # Unsupported media/interactive content gets a review event only.
                stop = body is not None and ' '.join(body.casefold().strip().split()).rstrip('.!') in STOP_WORDS
                events.append(Event(waba, phone, mid, 'text' if body is not None else 'review', ts, customer, body, optout_candidate=stop, contact_name=contact_names.get(customer)))
            for receipt in _list(value.get('statuses', [])):
                receipt = _dict(receipt)
                status = receipt.get('status')
                if status not in ('sent', 'delivered', 'read', 'failed', 'deleted'):
                    status = 'review'
                events.append(Event(waba, phone, _str(receipt.get('id'), ID), 'receipt', _timestamp(receipt.get('timestamp')), _str(receipt.get('recipient_id'), PHONE), status=status))
            if len(events) > MAX_EVENTS:
                raise InvalidWebhook('batch too large')
    return tuple(events)


class Inbox(Protocol):
    async def persist(self, event: Event) -> bool:
        """Atomically resolve current tenant by WABA+phone ID, bind recipient,
        encrypt content, enforce retention, record exact replay or conflict,
        and apply opt-out/hold before returning True. Unknown binding: quarantine
        without tenant delivery or reject. Never send from this method.
        """


async def ingest(raw: bytes, signature: str, secret: bytes, inbox: Inbox) -> bool:
    """True only after all parsed events are durably accepted. Retry on False.
    Partial batch commits must be safe to replay via the store's event key.
    """
    events = parse(raw, signature, secret)
    for event in events:
        try:
            if await inbox.persist(event) is not True:
                return False
        except Exception:
            return False
    return True

@dataclass(frozen=True)
class Eligibility:
    connected: bool = False
    consent: bool = False
    suppression_clear: bool = False
    tenant_verified: bool = False
    history_complete: bool = False
    billing_ready: bool = False
    owner_enabled: bool = False
    customer_reply_at: datetime | None = None
    approved_template: bool = False
    template_purpose_matches: bool = False

@dataclass(frozen=True)
class Recommendation:
    mode: str
    reason: str
    dispatch_authorized: bool = False


def recommend_message(gate: Eligibility, now: datetime, *, purpose: str = 'service') -> Recommendation:
    """Conservative review-only rule, not a provider authorization or cost claim.
    Marketing always uses separate campaign pipeline. Free-form replies only
    within a verified inbound service window, with a five-minute safety buffer.
    """
    if purpose != 'service':
        return Recommendation('blocked', 'use_marketing_engine')
    if not isinstance(gate, Eligibility) or not all(getattr(gate, name) is True for name in (
        'connected', 'consent', 'suppression_clear', 'tenant_verified', 'history_complete', 'billing_ready', 'owner_enabled')):
        return Recommendation('blocked', 'required_gate_missing')
    if not isinstance(now, datetime) or now.utcoffset() is None:
        return Recommendation('blocked', 'invalid_clock')
    last = gate.customer_reply_at
    if last is not None:
        if not isinstance(last, datetime) or last.utcoffset() is None or last > now:
            return Recommendation('blocked', 'invalid_inbound_time')
        if now - last < timedelta(hours=23, minutes=55):
            return Recommendation('review_text', 'service_window')
    if gate.approved_template is True and gate.template_purpose_matches is True:
        return Recommendation('review_template', 'approved_service_template')
    return Recommendation('blocked', 'template_required')
