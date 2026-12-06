"""Extract text only, never render, execute actions or open remote resources.
Runs as a short-lived child. Unsupported and image-bearing pages fail closed.
"""
import sys, io

def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CPU,(3,3))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    from pypdf import PdfReader
    raw=sys.stdin.buffer.read(100001)
    if len(raw)>100000:raise ValueError()
    reader=PdfReader(io.BytesIO(raw),strict=True)
    if reader.is_encrypted or not 1<=len(reader.pages)<=12:raise ValueError()
    parts=[]
    for page in reader.pages:
        if page.images:raise ValueError('Image-bearing page requires review')
        text=page.extract_text() or ''
        if not text.strip():raise ValueError('Unreadable page')
        parts.append(text)
        if sum(map(len,parts))>12000:raise ValueError()
    sys.stdout.buffer.write('\n'.join(parts).encode('utf-8'))
if __name__=='__main__':
    try:main()
    except Exception:sys.exit(1)
