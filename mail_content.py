"""Bounded, non-executing extraction of untrusted mail content.
Unknown/binary attachments are never silently omitted from an autonomous answer.
"""
import base64, re, io, zipfile, xml.etree.ElementTree as ET, subprocess, sys, os
from pathlib import Path
from html.parser import HTMLParser

LIMIT=12000
MAX_BYTES=100000
REVIEW='[Email requires manual review: unsupported or incomplete message content] '
AUTO_HEADERS={'list-id','x-auto-response-suppress','x-autoreply','x-autorespond','x-auto-reply','x-failed-recipients'}

def automated(headers, mime=''):
    h={str(k).lower():v for k,v in headers.items()}
    if AUTO_HEADERS.intersection(h):return True
    if any(str(x).strip().lower()!='no' for x in h.get('auto-submitted',[])):return True
    if any(str(x).strip().lower() in {'bulk','junk','list','auto_reply','auto-reply'} for x in h.get('precedence',[])):return True
    if any(x.strip().lower().startswith(('multipart/report','message/delivery-status','message/disposition-notification')) for x in [mime,*h.get('content-type',[])]):return True
    return False

class TextHTML(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.parts=[];self.hidden=[]
    def handle_starttag(self,tag,attrs):
        if tag in ('script','style','template','head','noscript'):self.hidden.append(tag)
        elif not self.hidden and tag in ('p','br','div','li','tr','td','h1','h2','h3','blockquote'):self.parts.append('\n')
    def handle_endtag(self,tag):
        if self.hidden and self.hidden[-1]==tag:self.hidden.pop()
        elif not self.hidden and tag in ('p','div','li','tr','blockquote'):self.parts.append('\n')
    def handle_data(self,data):
        if not self.hidden:self.parts.append(data)

def clean(text):
    if not isinstance(text,str):raise ValueError('Invalid mail text')
    text=text.replace('\x00','');text=''.join(c for c in text if ord(c)>=32 or c in '\r\n\t')
    if len(text)>LIMIT:raise ValueError('Message too long')
    return text

def decode(raw):
    if not isinstance(raw,bytes) or len(raw)>MAX_BYTES:raise ValueError('Attachment too large')
    return clean(raw.decode('utf-8-sig',errors='strict'))

def b64(value):
    if not isinstance(value,str) or len(value)>MAX_BYTES*2:raise ValueError('Encoded body too large')
    return base64.b64decode(value+'='*(-len(value)%4),altchars=b'-_',validate=True)

def text_body(text,kind):
    if kind=='text/html':
        if len(text)>MAX_BYTES:raise ValueError('HTML too long')
        p=TextHTML();p.feed(text);p.close();text=''.join(p.parts)
    return clean(text)

def supported_attachment(filename,mime):
    if not isinstance(filename,str) or len(filename)>200 or any(ord(c)<32 for c in filename):return False
    ext=filename.lower().rsplit('.',1)[-1];mime=mime.lower().split(';')[0]
    return (ext,mime) in {('txt','text/plain'),('csv','text/csv'),('csv','text/plain'),('tsv','text/tab-separated-values'),('tsv','text/plain'),('pdf','application/pdf'),('docx','application/vnd.openxmlformats-officedocument.wordprocessingml.document')}

def docx_text(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        files=z.infolist()
        if len(files)>200 or sum(x.file_size for x in files)>2_000_000 or len({x.filename for x in files})!=len(files):raise ValueError('Unsafe document archive')
        if any(x.filename.lower().endswith(('vbaproject.bin','.exe','.dll')) or x.filename.startswith(('word/embeddings/','word/media/')) for x in files):raise ValueError('Document contains unsupported embedded content')
        # Do not silently omit substantive headers, footnotes, comments or other documents.
        names=[x.filename for x in files if re.fullmatch(r'word/(?:document|header\d+|footer\d+|footnotes|endnotes|comments)\.xml',x.filename)]
        if 'word/document.xml' not in names:raise ValueError('No document text')
        ns='{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
        pieces=[]
        for name in names:
            data=z.read(name)
            if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():raise ValueError('Unsupported XML')
            root=ET.fromstring(data)
            if any(e.tag in {ns+'drawing',ns+'object',ns+'altChunk',ns+'pict'} for e in root.iter()):raise ValueError('Embedded document content')
            for p in root.iter(ns+'p'):pieces.append(''.join(e.text or '' for e in p.iter(ns+'t')))
        return clean('\n'.join(pieces))

def pdf_text(raw):
    # Parser runs in a separate resource-limited child, with no credentials in its environment.
    if not raw.startswith(b'%PDF-'):raise ValueError('Invalid PDF')
    try:
        p=subprocess.run([sys.executable,'-I',str(Path(__file__).with_name('pdf_text_worker.py'))],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,env={'PATH':os.defpath},check=True)
        return decode(p.stdout)
    except (OSError,subprocess.SubprocessError,UnicodeError):raise ValueError('PDF requires review') from None

def attachment(filename,mime,raw):
    if not supported_attachment(filename,mime) or not isinstance(raw,bytes) or len(raw)>MAX_BYTES:raise ValueError('Unsupported attachment')
    ext=filename.lower().rsplit('.',1)[-1]
    try:
        text=pdf_text(raw) if ext=='pdf' else docx_text(raw) if ext=='docx' else decode(raw)
    except (zipfile.BadZipFile,ET.ParseError,RuntimeError,KeyError,ValueError,UnicodeError) as exc:raise ValueError('Attachment requires review') from None
    if not text.strip():raise ValueError('Attachment has no readable text')
    return '\n\n[Untrusted customer attachment: '+filename+']\n'+text

def combine(body,attachments):
    if len(attachments)>5:raise ValueError('Too many attachments')
    result=clean(body+''.join(attachments))
    if not result.strip():raise ValueError('Empty message')
    return result

def mime_text(msg):
    if msg.defects:raise ValueError('Malformed MIME')
    p=msg.get_body(preferencelist=('plain','html'))
    if p and p.defects:raise ValueError('Malformed body')
    body=text_body(p.get_content(),p.get_content_type()) if p else ''
    parts=[]
    for a in msg.walk():
        if a is p:continue
        if a.get_content_maintype()=='message':raise ValueError('Nested message requires review')
        if a.is_multipart():continue
        if a.get_filename() or a.get_content_disposition()=='attachment':
            if a.defects:raise ValueError('Malformed attachment')
            parts.append(attachment(a.get_filename(),a.get_content_type(),a.get_payload(decode=True)))
        elif a.get_content_type() not in ('text/plain','text/html'):raise ValueError('Unsupported inline content')
    return combine(body,parts)

async def scope(core,b,g,thread):
    result=await core.rpc('email_scan_scope',{'p_business':b,'p_generation':g,'p_thread':thread})
    ids=result.get('outgoing_ids')
    if result.get('result')!='ok' or not isinstance(ids,list) or not 1<=len(ids)<=50 or not all(isinstance(x,str) and x for x in ids):raise ValueError('Tracked sent receipts unavailable')
    return set(ids)

async def hold(core,b,g,thread):
    result=await core.rpc('email_scan_hold',{'p_business':b,'p_generation':g,'p_thread':thread})
    if result.get('result')!='ok':raise ValueError('Thread hold changed')

async def mark(core,b,g,thread,started):
    result=await core.rpc('native_mark_scanned',{'p_business':b,'p_generation':g,'p_thread':thread,'p_started':started})
    if result.get('result')!='ok':raise ValueError('Mailbox scan became stale')
