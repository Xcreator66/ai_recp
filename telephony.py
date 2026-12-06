"""Exotel + Sarvam Speech. No network activity unless explicitly enabled."""
import asyncio, base64, hashlib, hmac, io, json, math, os, re, struct, time, wave, logging
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
from uuid import UUID
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
if __package__:
    from . import gmail, voice, automation, call_results, config_center
else:
    import gmail, voice, automation, call_results, config_center
router=APIRouter()
EXOTEL_HOSTS=frozenset(('api.in.exotel.com','api.exotel.com'))
SAFE_ID=re.compile(r'^[A-Za-z0-9_-]{1,128}$')
PHONE=re.compile(r'^\+91[6-9][0-9]{9}$')
LANG={'en':('en-IN','ishita'),'hi':('hi-IN','priya'),'pa':('pa-IN','suhani')}
CONSENT={'en':('I am an automated receptionist following up on your enquiry. This call uses AI speech processing and stores a transcript. Say yes to continue, or no to end.','Please ask your question now.'),'hi':('मैं आपकी पूछताछ के लिए स्वचालित रिसेप्शनिस्ट हूँ। इस कॉल में एआई आवाज़ प्रोसेसिंग और लिखित बातचीत का संग्रह होगा। जारी रखने के लिए हाँ कहें, या नहीं कहें।','कृपया अपना सवाल पूछें।'),'pa':('ਮੈਂ ਤੁਹਾਡੀ ਪੁੱਛਗਿੱਛ ਲਈ ਆਟੋਮੈਟਿਕ ਰਿਸੈਪਸ਼ਨਿਸਟ ਹਾਂ। ਇਸ ਕਾਲ ਵਿੱਚ ਏਆਈ ਆਵਾਜ਼ ਪ੍ਰੋਸੈਸਿੰਗ ਅਤੇ ਲਿਖਤੀ ਗੱਲਬਾਤ ਸੰਭਾਲੀ ਜਾਵੇਗੀ। ਜਾਰੀ ਰੱਖਣ ਲਈ ਹਾਂ ਕਹੋ, ਨਹੀਂ ਤਾਂ ਨਾਂਹ ਕਹੋ।','ਕਿਰਪਾ ਕਰਕੇ ਆਪਣਾ ਸਵਾਲ ਪੁੱਛੋ।')}
log=logging.getLogger(__name__)
# Only high-specificity automated greeting phrases; not general mentions of voicemail.
VOICEMAIL=re.compile(r'\b(?:leave (?:a|your) message (?:after|at) the (?:tone|beep)|you have reached the voicemail|your call has been forwarded to (?:an|the) (?:automatic )?voice message system|the person you are calling is not available)\b',re.I)
YES={'yes','yes please','हाँ','हां','जी हाँ','जी हां','ਹਾਂ','ਹਾਂ ਜੀ','ਜੀ ਹਾਂ'}

def cfg():
    if os.getenv('ENABLE_LIVE_VOICE')!='true':return None
    try:
        account=os.environ['EXOTEL_ACCOUNT_SID'];key=os.environ['EXOTEL_API_KEY'];token=os.environ['EXOTEL_API_TOKEN'];url=os.environ['VOICE_PUBLIC_ORIGIN'].rstrip('/');speech=os.environ['SARVAM_API_KEY'];secret=base64.urlsafe_b64decode(os.environ['VOICE_SIGNING_KEY']);cipher=base64.urlsafe_b64decode(os.environ['VOICE_TRANSCRIPT_KEY']);capacity=int(os.environ['VOICE_CONCURRENT_CHANNELS'])
        host=os.getenv('EXOTEL_VOICE_HOST','api.in.exotel.com').strip().lower()
        if host not in EXOTEL_HOSTS:return None
        u=urlparse(url)
        if not 1<=capacity<=1000 or not SAFE_ID.fullmatch(account) or not key or not token or u.scheme!='https' or not u.hostname or u.username or u.password or u.path or u.query or u.fragment or not speech or len(secret)!=32 or len(cipher)!=32 or secret==cipher:return None
        return dict(account=account,key=key,token=token,url=url,speech=speech,secret=secret,cipher=cipher,capacity=capacity,host=host)
    except (ValueError,KeyError,TypeError):return None

def scoped(c,b,phone=None,caller=None):
    return {**c,'b':str(UUID(str(b))),'phone':phone,'caller':caller}

def independent_enabled():
    return all(os.getenv(key, '').lower() == 'true' for key in
               ('ENABLE_RC7_PHONE_DISPATCH', 'ENABLE_RC7_EXOTEL_ADAPTER', 'ENABLE_USAGE_GUARD', 'ENABLE_LIVE_VOICE'))


def receipt_config():
    """Read-only provider credentials, available to verified operator recovery while dialing is stopped."""
    account = os.getenv('EXOTEL_ACCOUNT_SID', '')
    host = os.getenv('EXOTEL_VOICE_HOST', 'api.in.exotel.com').strip().lower()
    key, token = os.getenv('EXOTEL_API_KEY'), os.getenv('EXOTEL_API_TOKEN')
    if not SAFE_ID.fullmatch(account) or host not in EXOTEL_HOSTS or not key or not token:
        return None
    return {'account': account, 'host': host, 'key': key, 'token': token}

def signature(c,call,purpose):return hmac.new(c['secret'],f"voice-v1:{purpose}:{c['b']}:{call}".encode(),hashlib.sha256).hexdigest()
def valid(c,call,purpose,sig):return c is not None and len(sig)==64 and hmac.compare_digest(signature(c,call,purpose),sig)
def provider_url(c):
    host=c.get('host','api.in.exotel.com')
    if host not in EXOTEL_HOSTS:raise ValueError('Invalid Exotel voice host')
    return f"https://{host}/v1/Accounts/{c['account']}/Calls"
def request_fields(c,call,*,max_seconds=180):
    if __package__: from . import config_center
    else: import config_center
    if type(max_seconds) is not int or not 1<=max_seconds<=180:raise ValueError('Invalid call duration')
    cfg_cap = config_center._CONFIG_CACHE.get('call_max_duration_sec')
    effective_max = min(max_seconds, int(cfg_cap)) if isinstance(cfg_cap, int) and 1 <= cfg_cap <= 180 else max_seconds
    media=c['url'].replace('https://','wss://',1)+f"/voice/media/{c['b']}/{call}?sample-rate=16000&sig={signature(c,call,'media')}"
    callback=c['url']+f"/voice/status/{c['b']}/{call}?sig={signature(c,call,'status')}"
    if len(media)>600:raise ValueError('Media URL too long')
    return {'From':c['phone'],'CallerId':c['caller'],'StreamUrl':media,'StreamType':'bidirectional','Record':'false','TimeLimit':str(effective_max),'CustomField':call,'StatusCallback':callback,'StatusCallbackEvents[]':'terminal'}

async def dial(c,call,*,max_seconds=180):
    # One POST only. Any timeout or malformed receipt is ambiguous, never retried.
    async with httpx.AsyncClient(timeout=15,follow_redirects=False) as client:
        r=await client.post(provider_url(c)+'/connect',auth=(c['key'],c['token']),files={k:(None,v) for k,v in request_fields(c,call,max_seconds=max_seconds).items()});r.raise_for_status();sid=r.json()['Call']['Sid']
    if not isinstance(sid,str) or not SAFE_ID.fullmatch(sid):raise ValueError('Invalid receipt')
    return sid

async def details(c,sid):
    if not isinstance(sid,str) or not SAFE_ID.fullmatch(sid):raise ValueError('Invalid provider ID')
    async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
        r=await client.get(provider_url(c)+'/'+sid+'.json',auth=(c['key'],c['token']));r.raise_for_status();d=r.json()['Call']
    if d.get('Sid')!=sid:raise ValueError('Mismatched provider receipt')
    return d

async def cycle():
    config=cfg()
    if not config or not automation.live_auto():return 'disabled'
    cfg_rt = await config_center.effective_config(strict=True)
    if cfg_rt.get('maintenance_mode') or not cfg_rt.get('config_available', True):return 'maintenance'
    m=gmail.core();r=await m.rpc('telephony_candidate',{'p_capacity':config['capacity']})
    if r.get('result')!='ok':return 'idle'
    if not PHONE.fullmatch(r.get('phone') or '') or not re.fullmatch(r'\+?[0-9]{8,16}',r.get('caller') or ''):return 'blocked'
    c=scoped(config,r['business_id'],r['phone'],r['caller'])
    call=str(UUID(r['call_id']));args={'p_business':c['b'],'p_call':call};started=datetime.now(timezone.utc).isoformat()
    ctx=await m.rpc('telephony_sync_context',args)
    if ctx.get('result')!='ok':return 'blocked'
    if str(ctx.get('refresh_cipher') or '').startswith('imap1:'):
        if __package__: from . import standard_email
        else: import standard_email
        if not standard_email.automatic_enabled() or await m.rpc('standard_calls_approved',{'p_business':c['b']}) is not True:return 'blocked'
    if str(ctx.get('refresh_cipher') or '').startswith('ms1:') and os.getenv('ENABLE_MICROSOFT_AUTO_EMAIL','').lower()!='true':return 'blocked'
    sync=await gmail.sync_data(c['b'],ctx)
    if sync['checked']!=1 or sync['accepted'] or cfg()!=config or not automation.live_auto():return 'blocked'
    reservation=await m.rpc('telephony_claim',{**args,'p_phone':c['phone'],'p_synced_after':started,'p_capacity':config['capacity'],'p_caller':c['caller']})
    if reservation.get('result')!='ok':return 'blocked'
    sid=None
    try:
        if __package__: from . import usage_guard
        else: import usage_guard
        await usage_guard.reserve(c['b'],'call',call)
    except HTTPException:
        await m.rpc('telephony_not_submitted',args)
        return 'blocked'
    try:
        if cfg()==config and automation.live_auto() and await m.rpc('telephony_active',{**args,'p_phone':c['phone']}) is True:sid=await dial(c,call)
        else:
            await m.rpc('telephony_not_submitted',args)
            return 'blocked'
    except (httpx.HTTPError,ValueError,KeyError,TypeError):pass
    # Unknown provider acceptance remains reserved; never redial an uncertain attempt.
    try:
        receipt=await m.rpc('telephony_receipt',{**args,'p_sid':sid})
        if receipt.get('result')!='ok':
            # A verified callback can win the write race. Never submit a second call.
            current=await m.rpc('telephony_lookup',args)
            if sid and current.get('provider_sid')==sid:return 'dialing'
            log.warning('SAGI_CALL receipt_not_saved call=%s',call)
            return 'uncertain'
    except Exception:
        log.warning('SAGI_CALL receipt_write_failed call=%s',call)
        return 'uncertain'
    return 'dialing' if sid else 'uncertain'

async def reconcile_next():
    config=cfg()
    if not config:return 'disabled'
    r=await gmail.core().rpc('telephony_reconcile_next',{})
    if r.get('result')!='ok':return 'idle'
    result=await reconcile(scoped(config,r['business_id']),str(UUID(r['call_id'])))
    if result.get('result')!='ok':
        log.warning('SAGI_CALL reconciliation_rejected')
        return 'pending_verification'
    return 'checked'

async def reconcile(c,call):
    m=gmail.core();args={'p_business':c['b'],'p_call':call};r=await m.rpc('telephony_lookup',args)
    if r.get('result')!='ok' or not r.get('provider_sid'):raise HTTPException(409,'Call receipt unavailable')
    sid=r['provider_sid'];d=await details(c,sid)
    # Never trust callback body, which is only a wake-up signal. Read authoritative provider record.
    if d.get('CustomField')!=call:raise HTTPException(409,'Provider metadata mismatch')
    status=d.get('Status');duration=d.get('ConversationDuration')
    if duration is None or duration=='':
        if r.get('rc7_independent') is True and status in ('completed','failed','busy','no-answer'):
            raise ValueError('Final provider duration unavailable')
        duration=0
    if status not in ('queued','in-progress','completed','failed','busy','no-answer') or not (type(duration) is int or isinstance(duration,str) and re.fullmatch(r'[0-9]{1,4}',duration)):raise ValueError('Invalid provider state')
    duration=int(duration)
    if not 0<=duration<=3600:raise ValueError('Invalid duration')
    return await m.rpc('telephony_status',{**args,'p_sid':sid,'p_status':status,'p_duration':duration})

@router.post('/voice/status/{business}/{call}')
async def callback(business:UUID,call:UUID,request:Request,sig:str=''):
    config=cfg();c=scoped(config,business) if config else None;call=str(call)
    if not valid(c,call,'status',sig):raise HTTPException(403,'Callback rejected')
    # Bounded request, no untrusted provider fields used to update status.
    body=bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body)>16384:raise HTTPException(413,'Callback too large')
    try:
        try: result=await reconcile(c,call)
        except HTTPException as exc:
            if exc.status_code!=409 or exc.detail!='Call receipt unavailable':raise
            # Only a hint. The authenticated provider lookup must bind the SID to this exact call UUID.
            form=parse_qs(body.decode('utf-8'),max_num_fields=100)
            hints=form.get('CallSid',[])
            if len(hints)!=1 or not SAFE_ID.fullmatch(hints[0]):raise
            sid=hints[0];d=await details(c,sid)
            if d.get('CustomField')!=call:raise HTTPException(409,'Provider metadata mismatch')
            receipt=await gmail.core().rpc('telephony_receipt',{'p_business':c['b'],'p_call':call,'p_sid':sid})
            if receipt.get('result')!='ok':raise HTTPException(409,'Call state unavailable')
            result=await reconcile(c,call)
    except (httpx.HTTPError,ValueError,KeyError,TypeError):raise HTTPException(503,'Provider verification unavailable') from None
    if result.get('result')!='ok':raise HTTPException(409,'Call state unavailable')
    return {'ok':True}

def pcm_wav(pcm):
    out=io.BytesIO()
    with wave.open(out,'wb') as w:w.setnchannels(1);w.setsampwidth(2);w.setframerate(16000);w.writeframes(pcm)
    return out.getvalue()

async def speech_request(c,kind,quantity,path,**kwargs):
    # Internal metering: one sequence per request, including consent audio; no automatic replay.
    seq=c.get('_speech_seq',0)+1;c['_speech_seq']=seq
    confirmed=False
    try:
        async with httpx.AsyncClient(timeout=12,follow_redirects=False) as client:
            r=await client.post('https://api.sarvam.ai/'+path,headers={'api-subscription-key':c['speech']},**kwargs);r.raise_for_status();confirmed=True;return r.json()
    finally:
        if c.get('_call'):
            try:await gmail.core().rpc('billing_speech',{'p_business':c['b'],'p_call':c['_call'],'p_source':str(seq),'p_kind':kind,'p_quantity':quantity if confirmed else None})
            except Exception:logging.getLogger(__name__).error('Speech metering failed; reconcile provider usage for call %s',c['_call'])

async def recognize(c,lang,pcm):
    if not pcm or len(pcm)>320000 or len(pcm)%2:raise ValueError('Invalid speech input')
    locale,_=LANG[lang]
    d=await speech_request(c,'speech_stt_ms',math.ceil(len(pcm)/32),'speech-to-text',data={'model':'saaras:v4','mode':'transcribe','language_code':locale},files={'file':('turn.wav',pcm_wav(pcm),'audio/wav')})
    transcript=d.get('transcript')
    if not isinstance(transcript,str):raise ValueError('Invalid transcription response')
    return transcript.strip()[:500]

async def synthesize(c,lang,text):
    locale,speaker=LANG[lang]
    if not isinstance(text,str) or not text.strip() or len(text)>800:raise ValueError('Invalid speech output text')
    d=await speech_request(c,'speech_tts_char',len(text),'text-to-speech',json={'model':'bulbul:v3','text':text,'language_code':locale,'speaker':speaker,'speech_sample_rate':16000,'output_audio_codec':'wav','pace':1.0})
    audios=d.get('audios')
    if not isinstance(audios,list) or len(audios)!=1 or not isinstance(audios[0],str) or len(audios[0])>1400000:raise ValueError('Invalid speech response')
    raw=base64.b64decode(audios[0],validate=True)
    try:
        with wave.open(io.BytesIO(raw)) as w:
            if (w.getframerate(),w.getnchannels(),w.getsampwidth(),w.getcomptype())!=(16000,1,2,'NONE') or not 0<w.getnframes()<=480000:raise ValueError('Invalid speech format')
            pcm=w.readframes(w.getnframes())
            if len(pcm)!=2*w.getnframes():raise ValueError('Truncated speech output')
    except (wave.Error,EOFError) as e:raise ValueError('Invalid speech WAV') from e
    return pcm

def encrypted(c,call,turns):
    nonce=os.urandom(12);aad=f"voice:{c['b']}:{call}".encode();return base64.urlsafe_b64encode(nonce+AESGCM(c['cipher']).encrypt(nonce,json.dumps(turns,ensure_ascii=False).encode(),aad)).decode()

def positive(text):return text.strip().lower().strip(' .!?।,') in YES

def chunks(pcm):
    for i in range(0,len(pcm),3200):yield pcm[i:i+3200].ljust(3200,b'\0')

class AudioTurn:
    def __init__(self):self.data=bytearray();self.speech=False;self.quiet=0;self.prefix=bytearray()
    def feed(self,pcm):
        if not pcm or len(pcm)%2 or len(pcm)>100000:raise ValueError('Invalid PCM')
        samples=struct.unpack('<'+'h'*(len(pcm)//2),pcm);rms=math.sqrt(sum(x*x for x in samples)/len(samples));voiced=rms>350
        if not self.speech:
            if not voiced:self.prefix=(self.prefix+pcm)[-6400:];return None
            self.speech=True;self.data.extend(self.prefix)
        self.data.extend(pcm);self.quiet=0 if voiced else self.quiet+len(pcm)
        if self.quiet>=22400 or len(self.data)>=320000:return bytes(self.data[:320000])
        return None

async def read_event(ws,timeout=12):
    raw=await asyncio.wait_for(ws.receive_text(),timeout)
    if len(raw)>150000:raise ValueError('Frame too large')
    data=json.loads(raw)
    if not isinstance(data,dict):raise ValueError('Bad frame')
    return data

async def play(ws,c,lang,stream,text,mark,guard):
    pcm=await synthesize(c,lang,text)
    if not await guard():raise ValueError('Automation stopped')
    for chunk in chunks(pcm):await ws.send_json({'event':'media','stream_sid':stream,'media':{'payload':base64.b64encode(chunk).decode()}})
    await ws.send_json({'event':'mark','stream_sid':stream,'mark':{'name':mark}})
    # Half-duplex: wait for provider's actual playback marker; discard overlapping speech.
    deadline=time.monotonic()+len(pcm)/32000+8
    while time.monotonic()<deadline:
        ev=await read_event(ws,max(.1,deadline-time.monotonic()))
        if ev.get('event')=='stop':raise WebSocketDisconnect(1000)
        if ev.get('stream_sid')!=stream:continue
        if ev.get('event')=='mark' and ev.get('mark',{}).get('name')==mark:return
    raise TimeoutError('Playback not confirmed')

async def listen(ws,stream):
    turn=AudioTurn();end=time.monotonic()+15
    while time.monotonic()<end:
        try:ev=await read_event(ws,max(.1,end-time.monotonic()))
        except asyncio.TimeoutError:return b'' # Do not interpret a truncated utterance as consent.
        if ev.get('event')=='stop':raise WebSocketDisconnect(1000)
        if ev.get('stream_sid')!=stream or ev.get('event')!='media':continue
        pcm=base64.b64decode(ev['media']['payload'],validate=True);audio=turn.feed(pcm)
        if audio:return audio
    return b''

@router.websocket('/voice/media/{business}/{call}')
async def media(ws:WebSocket,business:UUID,call:UUID,sig:str=''):
    config=cfg();c=scoped(config,business) if config else None;call=str(call)
    if not valid(c,call,'media',sig) or not (automation.live_auto() or independent_enabled()) or not call_results.ready():await ws.close(code=1008);return
    await ws.accept();m=gmail.core();args={'p_business':c['b'],'p_call':call};sid=None;claimed=False;consented=False;turns=[];outcome='error';answered=0
    async def guard():
        mode_enabled = independent_enabled() if c.get('rc7_independent') else automation.live_auto()
        return os.getenv('ENABLE_USAGE_GUARD','').lower()=='true' and cfg()==config and mode_enabled and await m.rpc('telephony_active',{**args,'p_phone':c['phone']}) is True
    try:
        ev=await read_event(ws)
        if ev.get('event')=='connected':ev=await read_event(ws)
        if ev.get('event')!='start':raise ValueError('Missing start')
        start=ev['start'];stream=start['stream_sid'];sid=start['call_sid'];fmt=start['media_format']
        if not SAFE_ID.fullmatch(stream) or not SAFE_ID.fullmatch(sid) or start.get('account_sid')!=c['account'] or str(fmt.get('sample_rate'))!='16000' or str(fmt.get('bit_rate'))!='16' or fmt.get('encoding')!='audio/x-raw':raise ValueError('Invalid media format')
        # Confirm SID belongs to this dispatch (receipt can race first audio; wait boundedly).
        for _ in range(10):
            record=await m.rpc('telephony_lookup',args)
            if record.get('provider_sid')==sid and PHONE.fullmatch(record.get('phone') or ''):
                c['phone']=record['phone'];c['rc7_independent']=record.get('rc7_independent') is True;break
            await asyncio.sleep(.3)
        else:raise ValueError('Unverified call')
        d=await details(c,sid)
        if d.get('CustomField')!=call or not await guard():raise ValueError('Unverified call')
        ctx=await m.rpc('telephony_stream',{**args,'p_sid':sid,'p_phone':c['phone']})
        if ctx.get('result')!='ok':raise ValueError('Stream already used or blocked')
        claimed=True;c['_call']=call;lang=ctx['language'];intro,prompt=CONSENT[lang];_,hand,stop,end=voice.SCRIPTS[lang]
        await play(ws,c,lang,stream,intro,'consent',guard)
        audio=await listen(ws,stream)
        if not await guard():outcome='interrupted';return
        answer=await recognize(c,lang,audio) if audio else ''
        if not positive(answer):
            # No transcript is kept before affirmative consent. Silence and a voicemail
            # greeting are unavailable, not consent or a customer opt-out.
            outcome='unavailable' if not answer or VOICEMAIL.search(answer) else 'stop_requested' if voice.STOP.search(answer) else 'declined'
            return
        consented=True;turns=[{'speaker':'assistant','text':intro},{'speaker':'customer','text':answer}]
        await play(ws,c,lang,stream,prompt,'question',guard)
        for i in range(3):
            if not await guard():outcome='interrupted';return
            audio=await listen(ws,stream)
            if not await guard():outcome='interrupted';return
            q=await recognize(c,lang,audio) if audio else ''
            if not q or VOICEMAIL.search(q):outcome='unavailable';return
            turns.append({'speaker':'customer','text':q})
            if voice.STOP.search(q):outcome='stop_requested';return
            # A pause or reply arriving while speech recognition runs must not start AI work.
            if not await guard():outcome='interrupted';return
            result=await voice.conversation(voice.Conversation(language=lang,customer_available=True,questions=[q]),ctx['knowledge'],(c['b'],'voice:'+call+':'+str(i)),context=ctx.get('context'),history=turns[:-1]);outcome=result['outcome']
            response=result['transcript'][2]['text']
            # Keep short; exact evidence only. Save what was successfully played, not speculative answers.
            if len(response)>800:response=hand;outcome='needs_you'
            await play(ws,c,lang,stream,response,f'answer-{i}',guard);turns.append({'speaker':'assistant','text':response})
            if outcome!='completed':return
            answered+=1
        await play(ws,c,lang,stream,end,'end',guard);turns.append({'speaker':'assistant','text':end});outcome='completed'
    except (WebSocketDisconnect,asyncio.TimeoutError):
        if outcome not in ('needs_you','stop_requested'):outcome='interrupted'
    except (httpx.HTTPError,HTTPException,ValueError,KeyError,TypeError,RuntimeError):
        if outcome not in ('needs_you','stop_requested'):outcome='error'
    finally:
        if claimed:
            s_out, s_req, s_cb = voice.classify_structured_outcome(outcome, turns if consented else [], answered)
            await call_results.persist({
                **args,
                'p_sid': sid,
                'p_outcome': outcome,
                'p_cipher': encrypted(c, call, turns) if consented else None,
                'p_questions': answered,
                'p_structured_outcome': s_out,
                'p_requirements': s_req,
                'p_callback_delay_minutes': s_cb,
            }, m.rpc)
        try:await ws.close()
        except RuntimeError:pass
