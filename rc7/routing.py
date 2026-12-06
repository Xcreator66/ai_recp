"""Pure routing recommendation. The authenticated backend must supply fresh eligibility.

Do not invoke a provider from this result alone. The existing RC6 dispatch checks,
atomic reservations, consent and provider rules remain mandatory.
"""
from dataclasses import dataclass
from typing import Mapping, Sequence

CHANNELS = frozenset({'email', 'phone', 'whatsapp'})
# Every unresolved or successful attempt stops automatic channel escalation.
HOLD = frozenset({'pending', 'submitting', 'uncertain', 'accepted', 'replied', 'connected'})
STOP = frozenset({'opted_out', 'closed', 'handover'})
FALLBACK = frozenset({'definitively_failed', 'no_response_window_elapsed'})

@dataclass(frozen=True)
class Decision:
    action: str
    channel: str | None = None
    reason: str = ''
    dispatch_authorized: bool = False


def recommend(order: Sequence[str], eligible: Mapping[str, bool],
              outcomes: Mapping[str, str], *, paused: bool = False,
              fallback_allowed: bool = False) -> Decision:
    """Recommend at most one channel; unknown/missing readiness fails closed.

    outcomes must describe durable state for the same lead and contact cycle,
    including any attempt outside the current configured order.
    """
    if (not order or len(order) > 3 or len(set(order)) != len(order)
            or any(ch not in CHANNELS for ch in order)):
        raise ValueError('invalid channel order')
    if any(ch not in CHANNELS for ch in outcomes):
        raise ValueError('invalid outcome channel')
    if paused or any(state in STOP for state in outcomes.values()):
        return Decision('stop', reason='paused_or_terminal')
    if any(state in HOLD for state in outcomes.values()):
        return Decision('wait', reason='contact_in_progress_or_customer_engaged')
    if any(state not in FALLBACK for state in outcomes.values()):
        return Decision('wait', reason='unrecognized_outcome')
    if outcomes and not fallback_allowed:
        return Decision('wait', reason='fallback_not_approved')
    for channel in order:
        if channel not in outcomes and eligible.get(channel) is True:
            return Decision('recommend', channel, 'first_eligible_unattempted_channel')
    return Decision('handover', reason='no_eligible_unattempted_channel')
