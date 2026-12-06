"""Central, fail-closed bot verification when explicitly enabled."""
import os,re
import httpx
from fastapi import HTTPException

VERIFY_URL='https://challenges.cloudflare.com/turnstile/v0/siteverify'
ACTION='sagi_enquiry'

def settings():
    if os.getenv('ENABLE_PUBLIC_BOT_CHECK','').lower()!='true': return None
    key=os.getenv('TURNSTILE_SITE_KEY','').strip()
    secret=os.getenv('TURNSTILE_SECRET_KEY','').strip()
    host=os.getenv('TURNSTILE_FORM_HOST','').strip().lower()
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',key) or not secret or not re.fullmatch(r'[a-z0-9.-]{1,253}',host) or host.startswith('.') or host.endswith('.') or '..' in host:
        raise HTTPException(503,'Form protection unavailable')
    return key,secret,host

async def verify(site,mode,proof):
    config=settings()
    if config is None: return
    # Hosted and embedded forms run on Sagi's single registered hostname.
    # Legacy direct browser integrations need their own compatible verification.
    if mode!='form': raise HTTPException(403,'Use the Sagi hosted form or signed server integration')
    if not proof or len(proof)>2048: raise HTTPException(403,'Complete the security check and try again')
    _,secret,host=config
    try:
        async with httpx.AsyncClient(timeout=5,follow_redirects=False) as client:
            response=await client.post(VERIFY_URL,data={'secret':secret,'response':proof})
            response.raise_for_status()
            result=response.json()
    except (httpx.HTTPError,ValueError): raise HTTPException(503,'Form protection unavailable; retry')
    if not isinstance(result,dict): raise HTTPException(503,'Form protection unavailable; retry')
    if result.get('success') is not True or result.get('hostname')!=host or result.get('action')!=ACTION or result.get('cdata')!=str(site):
        raise HTTPException(403,'Security check expired or invalid; try again')
