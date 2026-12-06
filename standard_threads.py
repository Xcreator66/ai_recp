"""Bounded, fail-closed IMAP thread scanning and RFC reply preparation.
Only operator-certified dedicated mailboxes are eligible for automatic actions.
An IMAP account cannot prove messages outside its accessible folders exist.
"""
import hashlib, re, time
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
if __package__: from . import standard_email as s, mail_content
else: import standard_email as s; import mail_content

# Only unambiguous quoted/atom mailbox names. Reject literals and exotic syntax,
# rather than accidentally omit a selectable folder.
LIST = re.compile(rb'^\(([^()]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) ("(?:[^"\\]|\\.)*"|[^\s"{}]+)$', re.I)
MID = re.compile(r'<[^<>\s\x00-\x1f\x7f\"\\]{1,250}>')

def folders(m):
    typ, rows = m.list('""','"*"')
    if typ != 'OK' or not rows or len(rows)>64: raise ValueError('Mailbox folder listing incomplete')
    out=[]
    for row in rows:
        match=LIST.fullmatch(row) if isinstance(row,bytes) else None
        if not match: raise ValueError('Unsupported folder listing')
        flags=match[1].lower().split()
        if b'\\noselect' in flags or b'\\nonexistent' in flags: continue
        name=match[2]
        if name not in out: out.append(name)
    if not out or len(out)>32 or not any(x.strip(b'"').upper()==b'INBOX' for x in out):raise ValueError('Folder coverage incomplete')
    return out

def outgoing_ids(t):
    ids=t.get('outgoing_ids')
    if not isinstance(ids,list) or not 1<=len(ids)<=50 or any(not isinstance(x,str) or len(x)!=32 or not s.ID.fullmatch(x) for x in ids):raise ValueError('Unknown thread history')
    if t['thread_id'] not in ids:raise ValueError('Missing root message')
    return {s.root_id(x) for x in ids}

class ReviewRequired(ValueError):pass

def scan(v,t):
    own=outgoing_ids(t);linked=set(own);frontier=set(own);deadline=time.monotonic()+45;found={};total=0
    root=s.root_id(t['thread_id'])
    with s.mailbox(v) as m:
        names=folders(m);seen={folder:set() for folder in names}
        # Follow exact references to already verified incoming messages as well as Sagi sends.
        # Revisit earlier folders when a new parent is discovered in another folder.
        for depth in range(6):
            added=set()
            for folder in names:
                if time.monotonic()>deadline or m.select(folder,readonly=True)[0]!='OK':raise ValueError('Folder scan incomplete')
                uids=set()
                for mid in sorted(frontier):
                    if time.monotonic()>deadline:raise ValueError('Folder scan timed out')
                    if not MID.fullmatch(mid):raise ReviewRequired('Unsafe reference')
                    typ,rows=m.uid('SEARCH',None,'OR','HEADER','References',f'"{mid}"','HEADER','In-Reply-To',f'"{mid}"')
                    if typ!='OK' or not rows or not isinstance(rows[0],bytes):raise ValueError('Incomplete search')
                    uids.update(rows[0].split())
                    if len(uids)>100:raise ReviewRequired('Thread exceeds safe limit')
                for uid in sorted(uids-seen[folder]):
                    total+=1
                    if total>200 or time.monotonic()>deadline or not uid.isdigit():raise ReviewRequired('Thread scan bound exceeded')
                    typ,info=m.uid('FETCH',uid,'(RFC822.SIZE INTERNALDATE)');meta=b' '.join(x for x in info if isinstance(x,bytes));size=re.search(rb'RFC822.SIZE (\d+)',meta);dt=re.search(rb'INTERNALDATE "([^"]+)"',meta)
                    if typ!='OK' or not size or not dt or int(size[1])>500000:raise ReviewRequired('Message requires review')
                    received=datetime.strptime(dt[1].decode(),'%d-%b-%Y %H:%M:%S %z')
                    typ,body=m.uid('FETCH',uid,'(BODY.PEEK[])');raw=[x[1] for x in body if isinstance(x,tuple)]
                    if typ!='OK' or len(raw)!=1 or len(raw[0])>500000:raise ValueError('Message fetch incomplete')
                    msg=BytesParser(policy=policy.default).parsebytes(raw[0]);mids=msg.get_all('Message-ID',[])
                    if len(mids)!=1 or not MID.fullmatch(str(mids[0])):raise ReviewRequired('Missing message identity')
                    mid=str(mids[0]);senders=[a.lower() for _,a in getaddresses(msg.get_all('From',[]))]
                    if mid in own and senders==[v['email'].lower()]:seen[folder].add(uid);continue
                    if not (s.references(msg)&linked):raise ReviewRequired('Unmatched thread activity')
                    if root not in s.references(msg):msg['References']=root
                    rec=s.candidate(msg,t,v['email'],received)
                    if not rec:raise ReviewRequired('Automatic response, bounce or uncertain thread activity')
                    subject=msg.get_all('Subject',[])
                    if len(subject)!=1 or not str(subject[0]).strip() or len(str(subject[0]))>500 or any(ord(c)<32 for c in str(subject[0])):raise ReviewRequired('Invalid reply subject')
                    try:
                        if msg.get_all('Reply-To') and [a.lower() for _,a in getaddresses(msg.get_all('Reply-To',[]))]!=[t['customer_email'].lower()]:raise ValueError('Reply-To mismatch')
                        rec['p_body']=mail_content.mime_text(msg);safe=True
                    except (ValueError,TypeError,LookupError):rec['p_body']=mail_content.REVIEW+rec['p_body'][:10000];safe=False
                    key=rec['p_message'];previous=found.get(key)
                    row={'record':rec,'mid':mid,'subject':str(subject[0]),'received':received,'safe':safe,'raw_hash':hashlib.sha256(raw[0]).hexdigest()}
                    if previous and previous['raw_hash']!=row['raw_hash']:raise ReviewRequired('Conflicting copies of message')
                    if not previous or previous['received']>received:found[key]=row
                    seen[folder].add(uid)
                    if mid not in linked:added.add(mid)
            if not added:break
            if len(linked|added)>60:raise ReviewRequired('Thread reference limit')
            linked.update(added);frontier=added
        else:raise ReviewRequired('Thread reference depth exceeded')
        if set(folders(m))!=set(names):raise ValueError('Folder list changed during scan')
    return sorted(found.values(),key=lambda x:(x['received'],x['mid']))

def parent_for(rows,source):
    matches=[x for x in rows if x['record']['p_message']==source]
    if len(matches)!=1 or not matches[0]['safe']:raise ValueError('Reply requires review')
    p=matches[0]
    if any(x is not p and x['received']>=p['received'] for x in rows):raise ValueError('Newer conversation activity')
    return p['subject'],p['mid']
