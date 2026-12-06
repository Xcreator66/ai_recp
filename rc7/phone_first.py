"""Read-only contract for the RC7 phone-first database preflight.

No function in this module authorizes a provider request or a charge.
"""
from dataclasses import dataclass
from typing import Mapping

@dataclass(frozen=True)
class PhoneFirstReview:
    state: str
    blockers: tuple[str, ...]
    dispatch_authorized: bool = False


def interpret_preflight(response: object) -> PhoneFirstReview:
    """Fail closed for malformed or unexpectedly privileged responses."""
    if not isinstance(response, Mapping):
        return PhoneFirstReview('blocked', ('invalid_preflight',))
    if response.get('dispatch_enabled') is not False:
        return PhoneFirstReview('blocked', ('invalid_preflight',))
    if response.get('result') in ('forbidden', 'lead_unavailable'):
        return PhoneFirstReview('blocked', (str(response['result']),))
    if (response.get('result') != 'ok'
        or response.get('reservation_created') is not False
        or response.get('legacy_history_reconciled') is not False
        or response.get('requires_atomic_dispatch_gate') is not True):
        return PhoneFirstReview('blocked', ('invalid_preflight',))
    blockers = response.get('blockers')
    if not isinstance(blockers, list) or any(not isinstance(x, str) or not x for x in blockers):
        return PhoneFirstReview('blocked', ('invalid_preflight',))
    if response.get('review_state') == 'blocked' and blockers:
        return PhoneFirstReview('blocked', tuple(blockers))
    if response.get('review_state') == 'candidate_for_review' and not blockers:
        return PhoneFirstReview('review', ('atomic_dispatch_and_history_review_required',))
    return PhoneFirstReview('blocked', ('invalid_preflight',))
