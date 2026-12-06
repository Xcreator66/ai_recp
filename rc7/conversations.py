"""Review-only cross-channel context. No network, credentials or dispatch."""
from dataclasses import dataclass
from typing import Iterable

STOP = frozenset({'opted_out', 'owner_handover', 'owner_paused', 'closed'})
HOLD = frozenset({'customer_reply', 'call_connected', 'delivery_uncertain'})

@dataclass(frozen=True)
class ConversationReview:
    gate: str
    reason: str
    dispatch_authorized: bool = False


def review(observations: Iterable[str], *, legacy_blocked: bool = False,
           history_complete: bool = False) -> ConversationReview:
    """Stop is sticky across channels; incomplete history never permits action.

    This is a review signal, not permission or a substitute for the SQL gate.
    Even a complete, empty timeline requires the future dispatch gate.
    """
    seen = set(observations)
    if legacy_blocked or seen & STOP:
        return ConversationReview('stop', 'suppression_or_owner_control')
    if seen - STOP - HOLD:
        return ConversationReview('hold', 'unknown_observation')
    if seen & HOLD:
        return ConversationReview('hold', 'engaged_or_uncertain')
    if not history_complete:
        return ConversationReview('review', 'legacy_history_not_reconciled')
    return ConversationReview('review', 'dispatch_gate_required')
