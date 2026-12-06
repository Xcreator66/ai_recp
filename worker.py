"""Single supervised worker. Run python -m worker from the backend directory.
Provider submissions are never retried by this supervisor. Existing DB claims
and reconciliation remain authoritative. A lease is an operational guard,
not fencing of in-flight external API requests.
"""
import asyncio
import logging
import os
import random
import signal
import time
from dataclasses import dataclass, field
from uuid import uuid4
if __package__:
    from .automation import cycle
    from . import config_center, gmail, email_recovery
    from .telephony import cycle as voice_cycle, reconcile_next, cfg as voice_config
    from .notifications import cycle as notification_cycle
    from .marketing import cycle as marketing_cycle
    from .billing import cycle as billing_cycle
    from .rc7 import followup_worker, independent_calls
else:
    from automation import cycle
    import config_center, gmail, email_recovery
    from telephony import cycle as voice_cycle, reconcile_next, cfg as voice_config
    from notifications import cycle as notification_cycle
    from marketing import cycle as marketing_cycle
    from billing import cycle as billing_cycle
    from rc7 import followup_worker, independent_calls

log = logging.getLogger('receptionist.worker')
LEASE_SECONDS = 90
RENEW_SECONDS = 20

@dataclass
class LoopState:
    state: str = 'starting'
    failures: int = 0
    last_completed: float = 0.0
    started: float = 0.0
    def report(self):
        return {'state': self.state, 'failures': self.failures,
                'completed_age_seconds': int(max(0,time.monotonic()-self.last_completed)) if self.last_completed else None,
                'running_seconds': int(max(0,time.monotonic()-self.started)) if self.started else None}
    def healthy(self):
        return self.state in ('ok','disabled') and self.failures == 0 and (not self.started or time.monotonic()-self.started < 300)

def delay(failures, base):
    return min(120, max(base, 5 * 2 ** min(max(failures-1,0),5)))

async def wait(stop, seconds):
    try: await asyncio.wait_for(stop.wait(), timeout=seconds)
    except asyncio.TimeoutError: pass

@dataclass
class Supervisor:
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    identity: str = field(default_factory=lambda: str(uuid4()))
    states: dict = field(default_factory=dict)
    deadline: float = 0.0
    def may_work(self):
        return not self.stop.is_set() and time.monotonic() < self.deadline
    def snapshot(self):
        return {name: state.report() for name,state in self.states.items()}
    async def renew(self):
        # Measure from request start so network delay cannot extend the local lease.
        started=time.monotonic()
        result=await gmail.core().rpc('worker_renew', {'p_worker':self.identity,'p_status':self.snapshot()})
        if result is not True or time.monotonic() >= started+LEASE_SECONDS-10:
            self.stop.set(); return False
        self.deadline=started+LEASE_SECONDS-10
        return True
    async def heartbeat(self):
        while not self.stop.is_set():
            await wait(self.stop,RENEW_SECONDS)
            if self.stop.is_set():break
            if not self.may_work():
                self.stop.set();break
            try:
                if not await self.renew():log.warning('Worker lease lost; draining');break
            except Exception:
                # Stop scheduling on DB failure rather than guessing lease ownership.
                log.warning('Worker heartbeat unavailable; draining');self.stop.set();break
    async def run_loop(self,name,operation,interval,fast_results=(),fast_interval=2):
        state=self.states.setdefault(name,LoopState())
        while self.may_work():
            state.started=time.monotonic()
            try:
                result=await operation()
                state.failures=0
                state.state=('disabled' if result=='disabled' else 'deferred' if result in ('sync_deferred','provider_pilot','not_configured','credentials_unavailable','uncertain','pending_verification') else 'ok')
                state.last_completed=time.monotonic()
                seconds=fast_interval if result in fast_results else interval
            except Exception:
                state.failures+=1;state.state='error'
                seconds=delay(state.failures,interval)
                # No exception body or customer/provider payload in logs.
                log.warning('Worker loop %s failed; next cycle in %.0fs',name,seconds)
            finally:state.started=0.0
            await wait(self.stop,seconds+random.uniform(0,1))
        self.stop.set()
    async def purge_inbound(self):
        await gmail.core().rpc('number_purge', {})
        await gmail.core().rpc('media_purge', {})
        if os.getenv('ENABLE_RC7_PHONE_PROOF','').lower()=='true':
            await gmail.core().rpc('rc7_purge_phone_challenges', {})

    async def notify(self):
        email=self.states.get('email',LoopState()).healthy()
        voices=[s for k,s in self.states.items() if k.startswith('voice_')]
        voice=bool(voices) and all(s.healthy() for s in voices)
        return await notification_cycle(email,voice)
    async def recover(self):
        return await gmail.core().rpc('recover_stale_email',{})
    async def run(self):
        await config_center.effective_config()
        config=voice_config(); count=min(8,config['capacity']) if config else 1
        jobs=[('email',cycle,15,('processed',),2),
              ('followups',followup_worker.cycle,10,('processed',),2),
              ('followup_reconcile',followup_worker.reconcile_uncertain,20,('reconciled',),2),
              ('receipts',reconcile_next,5,('checked',),1),
              ('notifications',self.notify,30,(),2),('billing',billing_cycle,60,(),2),
              ('recovery',self.recover,60,(),2),('email_monitor',email_recovery.cycle,30,('checked',),5)]
        jobs.append(('marketing',marketing_cycle,15,('processed',),2))
        if independent_calls.telephony.independent_enabled():
            jobs.append(('voice_independent', independent_calls.cycle, 5, ('dialing',), 1))
        jobs.append(('inbound_retention', self.purge_inbound, 3600, (), 2))
        jobs += [(f'voice_{i}',voice_cycle,5,('dialing',),1) for i in range(count)]
        self.states={name:LoopState() for name,*_ in jobs}
        if not await self.renew():raise RuntimeError('Worker lease unavailable; another worker may be running')
        tasks=[asyncio.create_task(self.run_loop(*job)) for job in jobs]
        tasks.append(asyncio.create_task(self.heartbeat()))
        try:
            await asyncio.gather(*tasks)
        finally:
            self.stop.set()
            # Do not clear the lease early: a crash/ambiguous request may still be in flight.
            # On restart the database lease expires naturally.
            for task in tasks:
                if not task.done():task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)

async def main():
    supervisor=Supervisor()
    loop=asyncio.get_running_loop()
    for sig in (signal.SIGINT,signal.SIGTERM):
        try:loop.add_signal_handler(sig,supervisor.stop.set)
        except (NotImplementedError,RuntimeError):pass
    await supervisor.run()
    # A normal requested shutdown is handled by the process manager; lost lease
    # also exits so the manager can restart after its configured delay.

if __name__=='__main__':
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
