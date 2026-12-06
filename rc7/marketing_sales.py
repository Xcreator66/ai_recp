"""Review-only marketing-to-sales decisions from trusted backend snapshots.

No provider calls, lead writes, consent changes or sending authorization.
Never accept identity, receipt, or evidence assertions from a mobile client.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID
import re
import unicodedata

CHANNELS = frozenset({'email', 'whatsapp', 'phone'})
PROMOTION_CHANNELS = frozenset({'email', 'whatsapp'})
WINDOW = timedelta(days=30)  # local attribution policy, not provider policy


def _id(value):
    return isinstance(value, UUID) and value.int != 0


def _aware(value):
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


@dataclass(frozen=True)
class Reply:
    business: UUID
    customer: UUID
    event: UUID
    channel: str
    received_at: datetime
    text: str = field(repr=False)
    verified: bool = False
    identity_confirmed: bool = False
    # Server-resolved exact outbound reply reference, NOT an ID extracted from message text.
    reference: UUID | None = None
    reference_verified: bool = False


@dataclass(frozen=True)
class Delivery:
    business: UUID
    customer: UUID
    delivery: UUID
    campaign: UUID
    channel: str
    accepted_at: datetime
    verified: bool = False
    state: str = 'accepted'


@dataclass(frozen=True)
class Context:
    business: UUID
    customer: UUID
    history_complete: bool = False
    suppressed: bool = True
    owner_paused: bool = True
    existing_lead: UUID | None = None
    lead_verified: bool = False


@dataclass(frozen=True)
class Review:
    action: str
    reason: str
    intent: str = 'unknown'
    campaign: UUID | None = None
    delivery: UUID | None = None
    lead: UUID | None = None
    hold_marketing: bool = True
    dispatch_authorized: bool = False
    write_authorized: bool = False


# Conservative English-only candidate detection. Unrecognized language, quoted
# threads, ambiguous requests and negation are routed to review, never auto-send.
STOP = re.compile(r'\b(?:unsubscribe|opt[ -]?out|do not contact|don[’\']t contact|stop (?:sending|messaging|calling|contacting)|remove me|no more messages)\b')
NEGATIVE = re.compile(r'\b(?:not interested|no thanks|no thank you|not now|don[’\']t|do not|never|wrong number|not looking)\b')
CALLBACK = re.compile(r'\b(?:call me|call us|request a call|schedule a call|callback|call back)\b')
QUOTE = re.compile(r'\b(?:quotation|quote|pricing|price list|how much|cost estimate|rfq)\b')
INFO = re.compile(r'\b(?:catalog(?:ue)?|brochure|specifications|product details|more information|more details)\b')
INTEREST = re.compile(r'\b(?:interested|would like to buy|want to order|want to purchase)\b')


def classify_intent(text: str):
    normalized = ' '.join(unicodedata.normalize('NFKC', text).casefold().split())
    if normalized.rstrip('.!') == 'stop' or STOP.search(normalized):
        return 'optout_candidate'
    if NEGATIVE.search(normalized):
        return 'negative_or_ambiguous'
    # Quoted reply history must be stripped by the trusted inbound adapter.
    if re.search(r'(?m)^\s*>|\boriginal message\b|\bforwarded message\b', text, re.I):
        return 'unknown'
    if CALLBACK.search(normalized):
        return 'callback_candidate'
    if QUOTE.search(normalized):
        return 'quotation_candidate'
    if INFO.search(normalized):
        return 'information_candidate'
    if INTEREST.search(normalized):
        return 'interest_candidate'
    return 'unknown'


def review_reply(reply: Reply, context: Context, deliveries: list[Delivery], now: datetime) -> Review:
    """Return a single review action; campaign credit requires a verified exact reference.

    Every reply holds promotional outreach pending durable review. An opt-out
    candidate requires immediate suppression handling by the trusted adapter,
    including when no campaign can be attributed. No consent is inferred.
    """
    if (not isinstance(reply, Reply) or not isinstance(context, Context)
        or not all(_id(v) for v in (reply.business, reply.customer, reply.event))
        or reply.business != context.business or reply.customer != context.customer
        or reply.channel not in CHANNELS or reply.verified is not True
        or reply.identity_confirmed is not True or not _aware(now)
        or not _aware(reply.received_at) or reply.received_at > now
        or not isinstance(reply.text, str) or not 1 <= len(reply.text.strip()) <= 4096):
        return Review('quarantine', 'unverified_or_invalid_reply')
    intent = classify_intent(reply.text)
    if intent == 'optout_candidate':
        return Review('suppression_review', 'explicit_optout_candidate', intent)
    if context.suppressed is not False or context.owner_paused is not False:
        return Review('hold', 'suppression_or_owner_control', intent)
    if context.history_complete is not True:
        return Review('hold', 'incomplete_history', intent)
    if context.existing_lead is not None and (not _id(context.existing_lead) or context.lead_verified is not True):
        return Review('hold', 'unverified_lead_binding', intent)
    if not isinstance(deliveries, (list, tuple)) or len(deliveries) > 10000:
        return Review('hold', 'invalid_delivery_snapshot', intent)
    records = {}
    for d in deliveries:
        if (not isinstance(d, Delivery) or d.business != reply.business or d.customer != reply.customer
            or not _id(d.delivery) or not _id(d.campaign) or d.channel not in PROMOTION_CHANNELS
            or not _aware(d.accepted_at)):
            return Review('hold', 'invalid_or_mixed_delivery_scope', intent)
        if d.delivery in records and records[d.delivery] != d:
            return Review('hold', 'conflicting_delivery_receipts', intent)
        records[d.delivery] = d
    campaign = delivery = None
    if reply.reference is not None or reply.reference_verified is not False:
        if reply.reference_verified is not True or not _id(reply.reference):
            return Review('hold', 'unverified_reply_reference', intent)
        d = records.get(reply.reference)
        if (d is None or d.verified is not True or d.state not in ('accepted', 'delivered', 'read')
            or not timedelta(0) <= reply.received_at - d.accepted_at <= WINDOW):
            return Review('hold', 'reference_not_eligible', intent)
        # Same channel only unless the backend has independently resolved a
        # cross-channel reference (reference_verified contract above).
        campaign, delivery = d.campaign, d.delivery
    lead = context.existing_lead
    if intent in ('negative_or_ambiguous', 'unknown'):
        return Review('human_review', 'no_clear_positive_intent', intent, campaign, delivery, lead)
    if intent == 'callback_candidate':
        return Review('callback_review', 'separate_call_authorization_required', intent, campaign, delivery, lead)
    return Review('lead_review', 'update_existing_lead' if lead else 'resolve_or_create_lead', intent, campaign, delivery, lead)


@dataclass(frozen=True)
class Attribution:
    business: UUID
    customer: UUID
    event: UUID
    campaign: UUID
    delivery: UUID
    qualified_confirmed: bool = False


@dataclass(frozen=True)
class Counts:
    responding_customers: int
    qualified_customers: int
    response_events: int


def count_attribution(business: UUID, campaign: UUID, rows: list[Attribution]) -> Counts:
    """Count trusted, durably confirmed attribution records; never infer revenue.

    Conflicting event replays fail closed. Unique customers, not message volume,
    are counted for response and qualification KPIs. Caller must persist exact
    verified attribution and ensure lead qualification is owner-confirmed.
    """
    if not _id(business) or not _id(campaign) or len(rows) > 100000:
        raise ValueError('invalid report scope')
    seen = {}
    delivery_customers = {}
    for row in rows:
        if (not isinstance(row, Attribution) or row.business != business or row.campaign != campaign
            or not all(_id(v) for v in (row.customer, row.event, row.delivery))
            or type(row.qualified_confirmed) is not bool):
            raise ValueError('invalid attribution scope')
        if row.event in seen and seen[row.event] != row:
            raise ValueError('conflicting event')
        if row.delivery in delivery_customers and delivery_customers[row.delivery] != row.customer:
            raise ValueError('conflicting delivery owner')
        delivery_customers[row.delivery] = row.customer
        seen[row.event] = row
    return Counts(len({r.customer for r in seen.values()}),
                  len({r.customer for r in seen.values() if r.qualified_confirmed}), len(seen))
