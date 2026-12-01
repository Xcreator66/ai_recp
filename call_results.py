"""Encrypted, atomic call-result journal on an operator-provisioned persistent volume.
Only database writes are replayed. The database also holds the workspace if a
claimed stream has no saved outcome, including if the process/disk is lost.
"""
import asyncio, base64, json, logging, os, stat, tempfile, time
from pathlib import Path
from uuid import UUID
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
if __package__: from . import gmail
else: import gmail

log=logging.getLogger(__name__)
MAX_BYTES=160_000
MAX_FILES=1000
MAX_AGE=24*3600
AAD=b'sagi:rc5:call-result:'

def directory():
    raw=os.environ.get('VOICE_RESULT_SPOOL_DIR','')
    if not raw or os.name!='posix':raise OSError('Private POSIX call journal required')
    p=Path(raw)
    if not p.is_absolute() or p.is_symlink():raise OSError('Invalid call journal')
    info=p.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode & 0o077:raise OSError('Call journal must be owned by API with mode 0700')
    return p

def key():
    k=base64.urlsafe_b64decode(os.environ['VOICE_TRANSCRIPT_KEY'])
    if len(k)!=32:raise ValueError('Invalid call journal key')
    return k

def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def ready():
    try:
        p=directory();key()
        if sum(1 for _ in p.iterdir())>=MAX_FILES:return False
        # Test write/fsync before claiming or playing consent audio.
        fd,name=tempfile.mkstemp(prefix='.probe-',dir=p)
        try:os.fsync(fd)
        finally:os.close(fd);os.unlink(name)
        sync_dir(p);return True
    except (OSError,ValueError,KeyError):return False

def save(payload):
    p=directory();name=str(UUID(payload['p_call']))+'.pending';target=p/name
    if target.exists():raise OSError('Call result already journaled')
    data=json.dumps({'created_at':time.time(),'payload':payload},separators=(',',':')).encode()
    nonce=os.urandom(12);encrypted=nonce+AESGCM(key()).encrypt(nonce,data,AAD+name.encode())
    if len(encrypted)>MAX_BYTES:raise ValueError('Call journal too large')
    fd,tmp=tempfile.mkstemp(prefix='.result-',dir=p)
    try:
        with os.fdopen(fd,'wb') as f:f.write(encrypted);f.flush();os.fsync(f.fileno())
        # Atomic publish, without overwriting an existing result.
        os.link(tmp,target);os.unlink(tmp);sync_dir(p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return target

def remove(path):
    path.unlink(missing_ok=True);sync_dir(path.parent)

def read(path):
    if path.is_symlink() or path.stat().st_size>MAX_BYTES:raise ValueError('Invalid journal file')
    data=path.read_bytes();item=json.loads(AESGCM(key()).decrypt(data[:12],data[12:],AAD+path.name.encode()))
    if path.name!=str(UUID(item['payload']['p_call']))+'.pending':raise ValueError('Call ID mismatch')
    return item

async def flush(path, rpc=None):
    try:
        item=read(path)
        if time.time()-item['created_at']>MAX_AGE:
            # Never retain customer transcript indefinitely. DB hold is NOT cleared.
            log.error('SAGI_CALL journal_expired; manual review required');remove(path);return 'expired'
        result=await (rpc or gmail.core().rpc)('telephony_finish',item['payload'])
        if result.get('result') in ('ok','missing'):
            remove(path);return 'saved'
        log.error('SAGI_CALL finish_rejected; journal retained');return 'review'
    except FileNotFoundError:return 'gone'
    except Exception:
        log.error('SAGI_CALL finish_write_failed; journal retained');return 'retry'

async def persist(payload,rpc):
    try:path=save(payload)
    except Exception:
        # A disk outage must not prevent an immediate attempt to save an opt-out.
        # If both writes fail, the DB unresolved-stream hold still prevents new calls.
        log.error('SAGI_CALL journal_write_failed; attempting DB only')
        try:
            result=await rpc('telephony_finish',payload)
            if result.get('result')=='ok':return 'saved'
        except Exception:pass
        log.error('SAGI_CALL finish_write_failed; manual review required');return 'review'
    return await flush(path,rpc)

async def replay_once():
    try:p=directory()
    except OSError:return
    # Bounded, rotating processing; a rejected record cannot starve newer results.
    files=sorted(p.glob('*.pending'))
    if not files:return
    start=int(time.time()//30)*20%len(files)
    for path in (files[start:]+files[:start])[:20]:await flush(path)

async def replay_loop():
    while True:
        try:
            await gmail.core().rpc('voice_journal_heartbeat',{'p_ready':os.getenv('ENABLE_LIVE_VOICE')=='true' and ready()})
        except Exception:log.error('SAGI_CALL journal_heartbeat_failed')
        try:await replay_once()
        except Exception:log.error('SAGI_CALL journal_replay_failed')
        await asyncio.sleep(30)
