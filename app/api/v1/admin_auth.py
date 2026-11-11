"""
Admin UI authentication — SSO via oauth2-proxy + Microsoft Entra ID.

Authentication is handled externally by oauth2-proxy (OIDC + MFA).
This module only exposes the /me endpoint that returns the authenticated
user's identity and roles extracted from oauth2-proxy headers.
"""
import logging

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.auth.sso import SSOUser, get_current_user

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/auth", tags=["admin-auth"])


class MeResponse(BaseModel):
    email: str
    name: str | None
    roles: list[str]
    is_admin: bool


@router.get("/me", response_model=MeResponse)
async def me(user: SSOUser = Depends(get_current_user)):
    """Return the current user's identity and roles from Entra SSO."""
    return MeResponse(
        email=user.email,
        name=user.name,
        roles=user.roles,
        is_admin=user.is_admin,
    )
