"""RC7 provider boundary. No registered route or worker invokes this adapter.

A future DB gate must return a durable, single-use Permit and a trusted caller
number from the same atomic claim. Legacy callback compatibility is not yet
implemented for phone-only claims. Never enable an RC7 worker until verified.
"""
import os
import re
from uuid import UUID
from .phone_dispatch import Permit, Request
if '.' in __package__:
    from .. import telephony
else:
    import telephony


class ExotelAdapter:
    def __init__(self, *, approved_business: UUID, approved_caller: str):
        self.business = approved_business
        self.caller = approved_caller

    async def submit(self, permit: Permit) -> str:
        # Internal adapter-only switch. No public API or worker reaches it.
        if os.getenv('ENABLE_RC7_EXOTEL_ADAPTER','').lower() != 'true' or os.getenv('ENABLE_USAGE_GUARD','').lower() != 'true':
            raise RuntimeError('RC7 provider adapter disabled')
        if not isinstance(permit,Permit) or not isinstance(permit.request,Request):
            raise ValueError('Invalid dispatch permit')
        if not isinstance(self.business,UUID) or not self.business.int or permit.request.business != self.business:
            raise ValueError('Invalid business binding')
        if any(not isinstance(x,UUID) or not x.int for x in (permit.request.lead,permit.request.actor,permit.request.cycle,permit.call_id,permit.reservation)):
            raise ValueError('Invalid permit identifiers')
        if not isinstance(self.caller,str) or not re.fullmatch(r'\+?[0-9]{8,16}',self.caller):
            raise ValueError('Invalid approved caller')
        if not isinstance(permit.destination,str) or not telephony.PHONE.fullmatch(permit.destination):
            raise ValueError('Unsupported destination')
        if type(permit.max_seconds) is not int or not 1<=permit.max_seconds<=180:
            raise ValueError('Invalid authorized duration')
        config = telephony.cfg()
        if config is None:
            raise RuntimeError('Voice configuration unavailable')
        # Exactly one HTTP submission via the existing signed callback builder.
        # Exceptions are deliberately propagated to the coordinator as uncertain.
        return await telephony.dial(telephony.scoped(config,self.business,permit.destination,self.caller),
                                   str(permit.call_id),max_seconds=permit.max_seconds)
