"""Provider-neutral, fail-closed dispatch coordinator.

The trusted persistence adapter MUST atomically exclude legacy/RC7 work, recheck
consent and all live gates, reserve cost, and persist unresolved state BEFORE
returning a one-time permit. No client-supplied authorization is accepted.
"""
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID
import asyncio
import re
from .phone_first import interpret_preflight

@dataclass(frozen=True)
class Request:
    business: UUID
    lead: UUID
    actor: UUID
    cycle: UUID  # stable server-generated contact cycle, never regenerated on retry

@dataclass(frozen=True)
class Permit:
    request: Request
    call_id: UUID
    destination: str
    max_seconds: int
    reservation: UUID
    caller: str | None = None

@dataclass(frozen=True)
class Outcome:
    state: str
    reason: str

class Gate(Protocol):
    async def begin(self, request: Request) -> Permit | None:
        """Fresh atomic claim + paid reservation + exclusive unresolved state.

        Return None for repeats (including uncertain submissions), any denial,
        or pre-existing legacy work. Only a newly committed claim may return a permit.
        """
    async def active(self, permit: Permit) -> bool:
        """Revalidate consent, entitlement, suppression, limits, worker and claim."""
    async def not_submitted(self, permit: Permit) -> bool:
        """Close only a known never-submitted claim; reconcile reservation safely."""
    async def receipt(self, permit: Permit, sid: str) -> bool:
        """Record provider SID durably; compare existing callback binding."""
    async def uncertain(self, permit: Permit) -> None:
        """Keep unresolved claim and reservation; queue authoritative reconciliation."""

class Provider(Protocol):
    async def submit(self, permit: Permit) -> str:
        """Single attempt, no transport retries. Bind call_id and enforce duration."""

async def _hold(gate: Gate, permit: Permit) -> None:
    try:
        await gate.uncertain(permit)
    except Exception:
        # The begin contract already persists unresolved state; never retry dialing.
        pass

async def dispatch(request: Request, preflight: object, gate: Gate, provider: Provider,
                   *, enabled: bool = False) -> Outcome:
    if enabled is not True:
        return Outcome('disabled', 'feature_gate')
    if not isinstance(request, Request) or any(not isinstance(x, UUID) or x.int == 0 for x in (request.business, request.lead, request.actor, request.cycle)):
        return Outcome('blocked', 'invalid_request')
    if interpret_preflight(preflight).state != 'review':
        return Outcome('blocked', 'preflight_denied')
    return await dispatch_candidate(request, gate, provider, enabled=enabled)


async def dispatch_candidate(request: Request, gate: Gate, provider: Provider,
                             *, enabled: bool = False) -> Outcome:
    """Process a durable queue candidate. Only the atomic database gate can authorize I/O."""
    if enabled is not True:
        return Outcome('disabled', 'feature_gate')
    if not isinstance(request, Request) or any(not isinstance(x, UUID) or x.int == 0 for x in (request.business, request.lead, request.actor, request.cycle)):
        return Outcome('blocked', 'invalid_request')
    try:
        permit = await gate.begin(request)
    except Exception:
        # Claim may have committed. Do not dial or regenerate the contact cycle.
        return Outcome('hold', 'claim_unconfirmed')
    if permit is None:
        return Outcome('blocked', 'no_fresh_claim')
    if (not isinstance(permit, Permit) or permit.request != request
        or any(not isinstance(x, UUID) or x.int == 0 for x in (permit.call_id, permit.reservation))
        or not isinstance(permit.destination, str) or not re.fullmatch(r'\+91[6-9][0-9]{9}', permit.destination)
        or type(permit.max_seconds) is not int or not 1 <= permit.max_seconds <= 180):
        # Do not mutate a potentially wrong-tenant permit. The durable claim stays held.
        return Outcome('hold', 'invalid_permit')
    try:
        active = await gate.active(permit)
    except Exception:
        await _hold(gate, permit)
        return Outcome('hold', 'recheck_unconfirmed')
    if active is not True:
        try:
            if await gate.not_submitted(permit) is True:
                return Outcome('blocked', 'live_gate_denied')
        except Exception:
            pass
        await _hold(gate, permit)
        return Outcome('hold', 'closure_unconfirmed')
    try:
        sid = await provider.submit(permit)
        if not isinstance(sid, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', sid):
            await _hold(gate, permit)
            return Outcome('hold', 'provider_receipt_invalid')
        if await gate.receipt(permit, sid) is not True:
            await _hold(gate, permit)
            return Outcome('hold', 'receipt_unconfirmed')
        return Outcome('submitted', 'provider_receipt_recorded')
    except asyncio.CancelledError:
        # A cancellation cannot undo external submission. Claim was durable before I/O.
        raise
    except Exception:
        await _hold(gate, permit)
        return Outcome('hold', 'submission_unconfirmed')
