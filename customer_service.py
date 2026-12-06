"""Workspace-scoped customer requests and MFA-protected operator review."""
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

if __package__:
    from . import admin, gmail
else:
    import admin, gmail

router = APIRouter()
Kind = Literal['support', 'verification']
Auth = Annotated[str | None, Header()]


class CustomerCase(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    message: str = Field(min_length=8, max_length=1200)


class Review(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    status: Literal['resolved', 'approved', 'declined']
    reply: str = Field(min_length=2, max_length=1200)


async def customer_rpc(name, business, kind, authorization, **values):
    core = gmail.core()
    user = await core.user_id(authorization)
    result = await core.rpc(name, {'p_user':user, 'p_business':str(business), 'p_kind':kind, **values})
    if result.get('result') != 'ok':
        raise HTTPException(403 if result.get('result') == 'forbidden' else 409, 'Request unavailable.')
    return gmail.no_cache(result)


@router.get('/workspaces/{business}/service/{kind}')
async def list_requests(business:UUID, kind:Kind, authorization:Auth=None):
    return await customer_rpc('customer_case_list', business, kind, authorization)


@router.post('/workspaces/{business}/service/{kind}')
async def open_request(business:UUID, kind:Kind, body:CustomerCase, authorization:Auth=None):
    return await customer_rpc('customer_case_open', business, kind, authorization, p_message=body.message)


@router.get('/admin/api/workspaces/{business}/cases')
async def pending(business:UUID, authorization:Auth=None):
    actor = await admin.actor(authorization)
    return admin.result(await gmail.core().rpc('platform_customer_cases', {'p_actor':actor,'p_business':str(business)}))


@router.post('/admin/api/workspaces/{business}/cases/{case_id}')
async def review(business:UUID, case_id:UUID, body:Review, authorization:Auth=None):
    actor = await admin.actor(authorization)
    return admin.result(await gmail.core().rpc('platform_case_review', {
        'p_actor':actor, 'p_business':str(business), 'p_case':str(case_id),
        'p_status':body.status, 'p_reply':body.reply,
    }))

