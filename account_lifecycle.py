"""Authenticated deletion requests, not destructive account deletion."""
from typing import Annotated,Literal
from fastapi import APIRouter,Header,HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel,ConfigDict
router=APIRouter()
class DeletionRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    confirmation:Literal['DELETE MY ACCOUNT']

def core():
    if __package__: from . import main
    else: import main
    return main

async def request_state(auth,action):
    m=core(); user=await m.user_id(auth)
    result=await m.rpc('account_deletion_request',{'p_user':user,'p_action':action})
    if not isinstance(result,dict) or result.get('result')!='ok': raise HTTPException(503,'Account request unavailable')
    return JSONResponse({'status':result.get('status'),'requested_at':result.get('requested_at')},headers={'Cache-Control':'no-store'})

@router.get('/account/deletion')
async def deletion_status(authorization:Annotated[str|None,Header()]=None):
    return await request_state(authorization,'status')

@router.post('/account/deletion')
async def deletion_request(body:DeletionRequest,authorization:Annotated[str|None,Header()]=None):
    return await request_state(authorization,'request')

