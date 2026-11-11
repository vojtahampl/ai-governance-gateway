"""Conversation history API for Playground chat persistence."""
import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.sso import SSOUser, require_role
from app.conversations.models import Conversation
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/conversations", tags=["conversations"])

_require_user = require_role("gateway_user", "gateway_admin")


class ConversationSummary(BaseModel):
    id: str
    title: str
    model: str | None
    provider: str | None
    message_count: int
    updated_at: str


class ConversationDetail(BaseModel):
    id: str
    title: str
    model: str | None
    provider: str | None
    messages: list[dict]
    message_count: int
    created_at: str
    updated_at: str


class CreateConversationRequest(BaseModel):
    title: str = Field(default="New conversation", max_length=500)
    model: str | None = None
    provider: str | None = None
    messages: list[dict] = Field(default_factory=list)


class UpdateConversationRequest(BaseModel):
    messages: list[dict] | None = None
    title: str | None = None
    model: str | None = None
    provider: str | None = None


@router.get("", response_model=list[ConversationSummary])
async def list_conversations(
    user: SSOUser = Depends(_require_user),
    db: AsyncSession = Depends(get_db),
):
    """List conversations for the current user, newest first."""
    result = await db.execute(
        select(Conversation)
        .where(Conversation.user_email == user.email)
        .order_by(Conversation.updated_at.desc())
        .limit(100)
    )
    rows = result.scalars().all()
    return [
        ConversationSummary(
            id=str(c.id), title=c.title, model=c.model, provider=c.provider,
            message_count=c.message_count, updated_at=c.updated_at.isoformat(),
        )
        for c in rows
    ]


@router.post("", status_code=201)
async def create_conversation(
    body: CreateConversationRequest,
    user: SSOUser = Depends(_require_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a new conversation."""
    conv = Conversation(
        user_email=user.email,
        title=body.title[:500],
        model=body.model,
        provider=body.provider,
        messages=body.messages,
        message_count=len(body.messages),
    )
    db.add(conv)
    await db.commit()
    await db.refresh(conv)

    return {"id": str(conv.id), "title": conv.title}


@router.get("/{conversation_id}", response_model=ConversationDetail)
async def get_conversation(
    conversation_id: uuid.UUID,
    user: SSOUser = Depends(_require_user),
    db: AsyncSession = Depends(get_db),
):
    """Get full conversation with all messages."""
    result = await db.execute(
        select(Conversation).where(
            Conversation.id == conversation_id,
            Conversation.user_email == user.email,
        )
    )
    conv = result.scalar_one_or_none()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")

    return ConversationDetail(
        id=str(conv.id), title=conv.title, model=conv.model, provider=conv.provider,
        messages=conv.messages, message_count=conv.message_count,
        created_at=conv.created_at.isoformat(), updated_at=conv.updated_at.isoformat(),
    )


@router.patch("/{conversation_id}")
async def update_conversation(
    conversation_id: uuid.UUID,
    body: UpdateConversationRequest,
    user: SSOUser = Depends(_require_user),
    db: AsyncSession = Depends(get_db),
):
    """Update conversation — append messages, update model/provider."""
    result = await db.execute(
        select(Conversation).where(
            Conversation.id == conversation_id,
            Conversation.user_email == user.email,
        )
    )
    conv = result.scalar_one_or_none()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")

    if body.messages is not None:
        conv.messages = body.messages
        conv.message_count = len(body.messages)
    if body.title is not None:
        conv.title = body.title[:500]
    if body.model is not None:
        conv.model = body.model
    if body.provider is not None:
        conv.provider = body.provider
    conv.updated_at = datetime.now(timezone.utc)

    await db.commit()
    return {"ok": True}


@router.delete("/{conversation_id}", status_code=204)
async def delete_conversation(
    conversation_id: uuid.UUID,
    user: SSOUser = Depends(_require_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete a conversation."""
    result = await db.execute(
        select(Conversation).where(
            Conversation.id == conversation_id,
            Conversation.user_email == user.email,
        )
    )
    conv = result.scalar_one_or_none()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")

    await db.delete(conv)
    await db.commit()
