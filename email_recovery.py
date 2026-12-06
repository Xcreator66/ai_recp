"""Same-mailbox OAuth repair and persistent, bounded health monitoring."""
import base64, hashlib, secrets, logging, os, asyncio
from urllib.parse import urlencode
from uuid import UUID
from typing import Annotated
from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import HTMLResponse
if __package__: from . import gmail, universal_email as u, email_health as h
else: import gmail, universal_email as u, email_health as h
router=APIRouter(); log=logging.getLogger('uvicorn.error')
PREFIX='repair1.'
def fail(code): raise HTTPException({'forbidden':403,'stale':409,'not_connected':409,'rate_limited':429}.get(code,503),'Email connection unavailable')
async def owner(b,auth):
 m=gmail.core(); return m,await m.user_id(auth),str(b)
@router.get('/workspaces/{business}/email/monitor')
async def status(business:UUID,authorization:Annotated[str|None,Header()]=None):
 m,uid,b=await owner(business,authorization)
 r=await m.rpc('email_monitor_status',{'p_user':uid,'p_business':b})
 if r.get('result')!='ok':fail(r.get('result'))
 return gmail.no_cache({k:r.get(k) for k in ('provider','health','reason','checked_at')} | {'message':h.MESSAGES.get(r.get('reason'),'Mailbox access verified.' if r.get('health')=='healthy' else 'Access not yet verified.')})
@router.post('/workspaces/{business}/email/reconnect')
async def reconnect(business:UUID,authorization:Annotated[str|None,Header()]=None):
 m,uid,b=await owner(business,authorization)
 c=await gmail.manage(business,authorization,'status')
 if not c.get('confirmed') or not c.get('email'):fail('not_connected')
 s=await m.rpc('email_monitor_status',{'p_user':uid,'p_business':b}); provider=s.get('provider')
 if s.get('result')!='ok':fail(s.get('result'))
 if provider=='standard':return gmail.no_cache({'needs_password':True})
 if provider not in ('google','microsoft'):fail('stale')
 adapter=u if provider=='microsoft' else gmail
 cid,_,redirect,_=adapter.cfg();g=c['generation'];state=PREFIX+secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(64)
 challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
 r=await m.rpc('email_reconnect_start',{'p_user':uid,'p_business':b,'p_generation':g,'p_provider':provider,'p_state':gmail.digest(state),'p_verifier':adapter.seal(verifier,b,g,'repair:'+gmail.digest(state))})
 if r.get('result')!='ok':fail(r.get('result'))
 params={'client_id':cid,'redirect_uri':redirect,'response_type':'code','scope':u.SCOPES if provider=='microsoft' else gmail.SCOPE,'state':state,'code_challenge':challenge,'code_challenge_method':'S256','login_hint':c['email'],'prompt':'consent' if provider=='microsoft' else 'consent select_account'}
 if provider=='google':params['access_type']='offline'
 return gmail.no_cache({'authorization_url':(u.AUTH if provider=='microsoft' else 'https://accounts.google.com/o/oauth2/v2/auth')+'?'+urlencode(params)})
async def callback(provider,state,code,error):
 stage='consume';adapter=u if provider=='microsoft' else gmail
 try:
  if not state.startswith(PREFIX) or len(state)>128:return gmail.page(False)
  m=gmail.core();digest=gmail.digest(state);p=await m.rpc('email_reconnect_consume',{'p_state':digest,'p_provider':provider})
  if p.get('result')!='ok' or error or not code or len(code)>4096:return gmail.page(False)
  b,g=p['business_id'],p['generation'];cid,secret,redirect,_=adapter.cfg();stage='token'
  data={'client_id':cid,'client_secret':secret,'redirect_uri':redirect,'code':code,'code_verifier':adapter.unseal(p['verifier_cipher'],b,g,'repair:'+digest),'grant_type':'authorization_code'}
  if provider=='microsoft':
   data['scope']=u.SCOPES;t=await u.request('POST',u.TOKEN,data=data);scopes=u.scopes_ok(t)
  else:
   t=await gmail.google_json('POST',gmail.TOKEN,data=data);scopes=set(gmail.SCOPE.split()).issubset(t.get('scope','').split())
  if not scopes or not t.get('refresh_token') or not t.get('access_token'):return gmail.page(False,'permission_required')
  stage='profile';email=await u.profile(u.headers(t['access_token'])) if provider=='microsoft' else (await gmail.google_json('GET',gmail.API+'/profile',headers={'Authorization':'Bearer '+t['access_token']})).get('emailAddress','').strip().lower()
  if not email or '@' not in email or len(email)>254:return gmail.page(False,'mailbox_mismatch')
  stage='finish';r=await m.rpc('email_reconnect_finish',{'p_business':b,'p_generation':g,'p_state':digest,'p_provider':provider,'p_email':email,'p_refresh':adapter.seal(t['refresh_token'],b,g,'refresh')})
  if r.get('result')!='ok':return gmail.page(False,'mailbox_mismatch' if r.get('result')=='mailbox_mismatch' else 'connection_changed')
  return HTMLResponse('<!doctype html><meta charset=utf-8><title>Email</title><p>Email reconnected. Return to Sagi and refresh the connection.</p>',headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'"})
 except h.ProviderFailure as exc:log.warning('SAGI_EMAIL_REPAIR provider=%s stage=%s reason=%s',provider,stage,exc.reason);return gmail.page(False,exc.reason)
 except (HTTPException,KeyError,TypeError,ValueError):log.warning('SAGI_EMAIL_REPAIR provider=%s stage=%s',provider,stage);return gmail.page(False)
async def check(data):
 b,g=data['business_id'],data['generation'];reason=None
 try:
  if str(data.get('refresh_cipher') or '').startswith('imap1:'):
   if __package__: from . import standard_email
   else: import standard_email
   await standard_email.health(b,data)
  elif u.is_microsoft(data):await u.access(b,data)
  else:
   cid,secret,_,_=gmail.cfg();t=await gmail.google_json('POST',gmail.TOKEN,data={'client_id':cid,'client_secret':secret,'refresh_token':gmail.unseal(data['refresh_cipher'],b,g,'refresh'),'grant_type':'refresh_token'})
   if not t.get('access_token'):raise h.ProviderFailure('reauthorization_required')
   if 'scope' in t and not set(gmail.SCOPE.split()).issubset(t['scope'].split()):raise h.ProviderFailure('permission_required')
   p=await gmail.google_json('GET',gmail.API+'/profile',headers={'Authorization':'Bearer '+t['access_token']})
   if p.get('emailAddress','').lower()!=data['email'].lower():raise h.ProviderFailure('mailbox_mismatch')
 except h.ProviderFailure as exc:reason=exc.reason
 except HTTPException as exc:reason='connection_changed' if exc.status_code==409 else 'provider_configuration' if exc.status_code==503 else 'unknown'
 except (KeyError,TypeError,ValueError):reason='unknown'
 out=h.result('attention' if reason else 'healthy',reason)
 r=await gmail.core().rpc('email_monitor_finish',{'p_business':b,'p_generation':g,'p_claim':data['claim'],'p_health':out['health'],'p_reason':reason})
 if r.get('result')!='ok':fail('stale')
 return out
@router.post('/workspaces/{business}/email/monitor')
async def manual(business:UUID,authorization:Annotated[str|None,Header()]=None):
 m,uid,b=await owner(business,authorization);d=await m.rpc('email_monitor_claim',{'p_user':uid,'p_business':b})
 if d.get('result')!='ok':fail(d.get('result'))
 return gmail.no_cache(await check(d))
async def cycle():
 if os.getenv('ENABLE_EMAIL_MONITOR','').lower()!='true':return 'disabled'
 d=await gmail.core().rpc('email_monitor_claim',{})
 if d.get('result')=='idle':return 'idle'
 if d.get('result')!='ok':fail(d.get('result'))
 await check(d);return 'checked'
async def loop():
 while True:
  try:r=await cycle()
  except Exception:log.warning('SAGI_EMAIL_MONITOR cycle failed');r='error'
  await asyncio.sleep(5 if r=='checked' else 30)

if __name__=='__main__':
 logging.basicConfig(level=logging.INFO)
 asyncio.run(loop())
