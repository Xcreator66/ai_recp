"""Owner-issued, single-use upload tickets for bounded marketing media."""
import base64
import hashlib
import os
import re
import secrets
from typing import Annotated, Literal
from uuid import UUID
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, ConfigDict, Field
if __package__:
    from . import gmail, marketing
else:
    import gmail, marketing

router = APIRouter()
Auth = Annotated[str | None, Header()]
LIMIT = 8 * 1024 * 1024


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=1000)
    kind: Literal["image", "video"]


def enabled():
    if os.getenv("ENABLE_MARKETING_MEDIA_UPLOAD") != "true" or os.getenv("ENABLE_USAGE_GUARD") != "true" or not marketing.public_base():
        raise HTTPException(503, "Media hosting unavailable")


def digest(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise HTTPException(404, "Unavailable")
    return hashlib.sha256(token.encode()).hexdigest()


@router.post("/workspaces/{business}/marketing/upload-ticket")
async def ticket(business: UUID, body: Ticket, authorization: Auth = None):
    enabled()
    core = gmail.core()
    user = await core.user_id(authorization)
    token = secrets.token_urlsafe(32)
    if await core.rpc("media_ticket", {"p_business": str(business), "p_user": user, "p_hash": digest(token),
                      "p_title": body.title, "p_body": body.body, "p_kind": body.kind}) is not True:
        raise HTTPException(409, "Upload unavailable for this workspace")
    return gmail.no_cache({"upload_url": f"{marketing.public_base()}/marketing/upload/{token}"})


@router.get("/marketing/upload/{token}")
async def chooser(token: str):
    enabled()
    digest(token)
    nonce = secrets.token_urlsafe(16)
    page = """<!doctype html><html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Upload marketing material · Sagi</title><main><h1>Add marketing material</h1>
<p>Choose a JPEG, PNG or MP4, up to 8 MiB. Recipients can open the shared file for up to one year while your plan and media budget are active.</p>
<label>Photo or video <input id="file" type="file" accept="image/jpeg,image/png,video/mp4"></label>
<button id="save">Save material</button><p role="status" id="status"></p></main>
<script nonce="NONCE">
const save = document.querySelector('#save'), output = document.querySelector('#status');
save.onclick = async () => {
  const file = document.querySelector('#file').files[0];
  if (!file || !file.size || file.size > 8388608) {output.textContent='Choose a file up to 8 MiB.';return;}
  save.disabled=true;output.textContent='Uploading…';
  try {
    const response=await fetch(location.pathname,{method:'PUT',body:file,credentials:'omit',referrerPolicy:'no-referrer'});
    output.textContent=response.ok?'Saved. Return to Knowledge and refresh your materials.':'Upload unavailable. Check the format, plan and limits, then request a new upload.';
  } catch {output.textContent='Connection interrupted. Refresh Knowledge before trying again.';}
};
</script></html>"""
    return HTMLResponse(page.replace("NONCE", nonce), headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"})


def media_type(data, kind):
    if kind == "image":
        if data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR":
            return "image/png"
        if data.startswith(b"\xff\xd8\xff") and data.endswith(b"\xff\xd9"):
            return "image/jpeg"
    if kind == "video" and len(data) >= 16 and data[4:8] == b"ftyp" and data[8:12] in (b"isom",b"iso2",b"mp41",b"mp42",b"avc1",b"M4V "):
        return "video/mp4"
    raise HTTPException(415, "File format does not match the material")


@router.put("/marketing/upload/{token}")
async def upload(token: str, request: Request):
    enabled()
    hashed = digest(token)
    core = gmail.core()
    if request.headers.get("origin") not in (None, marketing.public_base()):
        raise HTTPException(403, "Origin unavailable")
    kind = await core.rpc("media_claim_upload", {"p_hash": hashed})
    if kind not in ("image", "video"):
        raise HTTPException(409, "Upload expired or spending limit reached")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > LIMIT:
            raise HTTPException(413, "Media exceeds 8 MiB")
        data.extend(chunk)
    mime = media_type(data, kind)
    link = secrets.token_urlsafe(32)
    if await core.rpc("media_finish_upload", {"p_hash": hashed, "p_link_hash": digest(link), "p_mime": mime,
              "p_url": f"{marketing.public_base()}/marketing/media/{link}",
              "p_data": base64.b64encode(data).decode("ascii")}) is not True:
        raise HTTPException(409, "Storage limit or subscription prevents upload")
    return Response(status_code=201)


@router.get("/marketing/media/{token}")
async def download(token: str):
    enabled()
    item = await gmail.core().rpc("media_download", {"p_hash": digest(token)})
    if not item:
        raise HTTPException(404, "Media unavailable")
    return Response(base64.b64decode(item["data"]), media_type=item["mime"],
                    headers={"Cache-Control":"private, no-store", "X-Content-Type-Options":"nosniff",
                             "Content-Security-Policy":"default-src 'none'; sandbox", "Referrer-Policy":"no-referrer"})


@router.delete("/workspaces/{business}/marketing/media/{asset}")
async def remove(business: UUID, asset: UUID, authorization: Auth = None):
    core = gmail.core()
    user = await core.user_id(authorization)
    if await core.rpc("media_delete", {"p_user": user, "p_business": str(business), "p_asset": str(asset)}) is not True:
        raise HTTPException(404, "Media unavailable")
    return Response(status_code=204)
