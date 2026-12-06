"""Database-backed first-contact calls. All provider I/O follows a durable single-use fence."""
import re
from uuid import UUID

from .exotel_adapter import ExotelAdapter
from .phone_dispatch import Permit, Request, dispatch_candidate

if '.' in __package__:
    from .. import config_center, gmail, telephony
else:
    import config_center, gmail, telephony


def request_from(row):
    return Request(*(UUID(row[key]) for key in ('business', 'lead', 'actor', 'cycle')))


class DatabaseGate:
    def __init__(self, rpc, config):
        self.rpc = rpc
        self.config = config

    async def begin(self, request):
        row = await self.rpc('rc7_phone_claim', {
            'p_user': str(request.actor), 'p_business': str(request.business),
            'p_lead': str(request.lead), 'p_cycle': str(request.cycle), 'p_capacity': self.config['capacity'],
        })
        if row.get('result') == 'blocked':
            return None
        if (row.get('result') != 'claimed' or request_from(row) != request
            or row['reservation'] != row['call_id'] or not re.fullmatch(r'\+?[0-9]{8,16}', row['caller'])):
            raise ValueError('Unconfirmed phone claim')
        return Permit(request, UUID(row['call_id']), row['destination'], row['max_seconds'],
                      UUID(row['reservation']), row['caller'])

    @staticmethod
    def ids(permit):
        return {'p_business': str(permit.request.business), 'p_call': str(permit.call_id)}

    async def active(self, permit):
        if not telephony.independent_enabled() or telephony.cfg() != self.config:
            return False
        return await self.rpc('rc7_phone_permit', {
            **self.ids(permit), 'p_cycle': str(permit.request.cycle), 'p_phone': permit.destination})

    async def not_submitted(self, permit):
        return await self.rpc('rc7_phone_abort', {**self.ids(permit), 'p_cycle': str(permit.request.cycle)})

    async def receipt(self, permit, sid):
        result = await self.rpc('telephony_receipt', {**self.ids(permit), 'p_sid': sid})
        if result.get('result') == 'ok':
            return True
        # A verified callback can bind this SID before the submit response arrives.
        row = await self.rpc('telephony_lookup', self.ids(permit))
        return row.get('result') == 'ok' and row.get('provider_sid') == sid

    async def uncertain(self, permit):
        await self.rpc('rc7_phone_hold', {**self.ids(permit), 'p_cycle': str(permit.request.cycle)})


class ApprovedLine:
    async def submit(self, permit):
        if not telephony.independent_enabled():
            raise RuntimeError('Independent calling paused')
        return await ExotelAdapter(approved_business=permit.request.business,
                                   approved_caller=permit.caller).submit(permit)


async def cycle():
    if not telephony.independent_enabled():
        return 'disabled'
    cfg = await config_center.effective_config(strict=True)
    if cfg.get('maintenance_mode') or not cfg.get('config_available', True):
        return 'maintenance'
    config = telephony.cfg()
    if config is None:
        return 'not_configured'
    rpc = gmail.core().rpc
    recovery = await rpc('rc7_phone_recover', {})
    if recovery == 'uncertain':
        return 'uncertain'
    row = await rpc('rc7_phone_candidate', {})
    if row.get('result') == 'idle':
        return 'idle'
    if row.get('result') != 'ok':
        raise ValueError('Invalid phone queue response')
    outcome = await dispatch_candidate(request_from(row), DatabaseGate(rpc, config), ApprovedLine(), enabled=True)
    return {'submitted': 'dialing', 'hold': 'uncertain'}.get(outcome.state, outcome.state)
