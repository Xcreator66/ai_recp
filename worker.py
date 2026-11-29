"""Run as a separate supervised server process: python -m backend.worker."""
import asyncio,logging,time
from .automation import cycle
from . import gmail
from .telephony import cycle as voice_cycle, reconcile_next, cfg as voice_config
from .notifications import cycle as notification_cycle
from .billing import cycle as billing_cycle
log=logging.getLogger('receptionist.worker')
voice_ok=True
async def voice_loop():
    global voice_ok
    while True:
        try:
            r=await voice_cycle();voice_ok=True
            await asyncio.sleep(1 if r=='dialing' else 5)
        except Exception:
            voice_ok=False;log.warning('Voice dispatch failed; no blind redial');await asyncio.sleep(10)
async def receipt_loop():
    while True:
        try:
            r=await reconcile_next();await asyncio.sleep(1 if r=='checked' else 5)
        except Exception:
            log.warning('Call receipt verification failed');await asyncio.sleep(10)
async def operations_loop():
    last_alert=last_billing=0.0
    while True:
        email_ok=True
        try: result=await cycle();log.info('cycle: %s',result)
        except Exception: result='error';email_ok=False;log.warning('Email cycle failed')
        if time.monotonic()-last_alert>=30 or not last_alert:
            try:await notification_cycle(email_ok,voice_ok)
            except Exception:log.warning('Notification cycle failed')
            last_alert=time.monotonic()
        if time.monotonic()-last_billing>=60 or not last_billing:
            try:await gmail.core().rpc('recover_stale_email',{})
            except Exception:log.warning('Email recovery check failed')
            try:await billing_cycle()
            except Exception:log.warning('Billing cycle failed')
            last_billing=time.monotonic()
        await asyncio.sleep(2 if result=='processed' else 15)
async def main():
    config=voice_config()
    count=min(8,config['capacity']) if config else 1
    await asyncio.gather(operations_loop(),receipt_loop(),*(voice_loop() for _ in range(count)))
if __name__=='__main__':
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
