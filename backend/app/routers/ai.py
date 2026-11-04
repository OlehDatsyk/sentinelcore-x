"""AI Security Analyst: persistent, context-aware investigation conversations."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import func, select

from ..config import get_settings
from ..deps import DB, CurrentUser, Writer, audit
from ..models import AIConversation, AIMessage, Incident, LogUpload, SecurityEvent, utcnow
from ..schemas import ConversationDetail, ConversationIn, ConversationOut, MessageIn, MessageOut
from ..security import enforce_rate_limit
from ..services.ai.base import AIError
from ..services.ai.context import resolve_context_object
from ..services.ai.service import analyst_reply, provider_health

router = APIRouter(prefix="/ai", tags=["ai-analyst"])


def _label(obj) -> str | None:
    if isinstance(obj, SecurityEvent):
        return f"Event {obj.ref}"
    if isinstance(obj, Incident):
        return f"Incident {obj.ref}: {obj.title}"
    if isinstance(obj, LogUpload):
        return f"Log file {obj.filename}"
    return None


def _conversation(db, user, conversation_id: str) -> AIConversation:
    """Conversations are private to their author, even within a workspace."""
    row = db.scalar(select(AIConversation).where(AIConversation.id == conversation_id, AIConversation.workspace_id == user.workspace_id, AIConversation.user_id == user.id))
    if row is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return row


def _out(db, conversation: AIConversation) -> ConversationOut:
    item = ConversationOut.model_validate(conversation)
    item.context_label = _label(resolve_context_object(db, conversation.workspace_id, conversation.context_type, conversation.context_id))
    return item


@router.get("/status")
def ai_status(user: CurrentUser, db: DB) -> dict:
    health = provider_health(db, user.workspace)
    usage = db.execute(select(func.coalesce(func.sum(AIMessage.input_tokens), 0), func.coalesce(func.sum(AIMessage.output_tokens), 0), func.count(AIMessage.id))
                       .join(AIConversation, AIConversation.id == AIMessage.conversation_id)
                       .where(AIConversation.workspace_id == user.workspace_id, AIMessage.mode == "live")).one()
    return {"mode": "demo" if health["state"] == "demo" else "live", **health, "usage": {"input_tokens": usage[0], "output_tokens": usage[1], "live_responses": usage[2]}}


@router.get("/conversations", response_model=list[ConversationOut])
def list_conversations(user: CurrentUser, db: DB, limit: Annotated[int, Query(ge=1, le=100)] = 50):
    rows = db.scalars(select(AIConversation).where(AIConversation.workspace_id == user.workspace_id, AIConversation.user_id == user.id).order_by(AIConversation.updated_at.desc()).limit(limit)).all()
    return [_out(db, row) for row in rows]


@router.post("/conversations", response_model=ConversationOut, status_code=201)
def create_conversation(payload: ConversationIn, user: Writer, db: DB):
    if bool(payload.context_type) != bool(payload.context_id):
        raise HTTPException(status_code=422, detail="Provide both a context type and a context ID, or neither.")
    if payload.context_type and resolve_context_object(db, user.workspace_id, payload.context_type, payload.context_id) is None:
        raise HTTPException(status_code=404, detail="The selected context was not found.")
    row = AIConversation(workspace_id=user.workspace_id, user_id=user.id, title=(payload.title or "New investigation").strip()[:160], context_type=payload.context_type, context_id=payload.context_id)
    db.add(row)
    db.commit()
    return _out(db, row)


@router.get("/conversations/{conversation_id}", response_model=ConversationDetail)
def get_conversation(conversation_id: str, user: CurrentUser, db: DB) -> ConversationDetail:
    row = _conversation(db, user, conversation_id)
    return ConversationDetail(**_out(db, row).model_dump(), messages=[MessageOut.model_validate(m) for m in row.messages])


@router.patch("/conversations/{conversation_id}", response_model=ConversationOut)
def update_conversation(conversation_id: str, payload: ConversationIn, user: Writer, db: DB):
    row = _conversation(db, user, conversation_id)
    if payload.title:
        row.title = payload.title.strip()[:160]
    if payload.context_type and payload.context_id:
        if resolve_context_object(db, user.workspace_id, payload.context_type, payload.context_id) is None:
            raise HTTPException(status_code=404, detail="The selected context was not found.")
        row.context_type, row.context_id = payload.context_type, payload.context_id
    db.commit()
    return _out(db, row)


@router.delete("/conversations/{conversation_id}", status_code=204)
def delete_conversation(conversation_id: str, request: Request, user: Writer, db: DB) -> Response:
    row = _conversation(db, user, conversation_id)
    db.delete(row)
    audit(db, "ai.conversation_deleted", user=user, request=request, target_type="ai_conversation", target_id=conversation_id)
    db.commit()
    return Response(status_code=204)


@router.post("/conversations/{conversation_id}/messages", response_model=MessageOut, status_code=201)
def send_message(conversation_id: str, payload: MessageIn, request: Request, user: Writer, db: DB):
    enforce_rate_limit(f"ai:{user.id}", 20, 60)
    conversation = _conversation(db, user, conversation_id)
    question = payload.content.strip()
    if not question:
        raise HTTPException(status_code=422, detail="Enter a question.")
    limit = get_settings().ai_history_messages
    # Earlier turns are stored without their data blocks, which stops old context from piling up.
    history = [{"role": m.role, "content": m.content} for m in conversation.messages[-limit:]]
    while history and history[0]["role"] != "user":
        history.pop(0)
    db.add(AIMessage(conversation_id=conversation.id, role="user", content=question))
    if conversation.title == "New investigation":
        conversation.title = question[:80]
    conversation.updated_at = utcnow()
    db.flush()
    try:
        outcome = analyst_reply(db, user.workspace, history, question, conversation.context_type, conversation.context_id)
    except AIError as exc:
        # The question stays in history, so the analyst can see what failed and retry.
        audit(db, "ai.failed", user=user, request=request, target_type="ai_conversation", target_id=conversation.id, kind=exc.kind)
        db.commit()
        raise HTTPException(status_code=exc.status_code, detail=exc.user_message) from exc
    message = AIMessage(conversation_id=conversation.id, role="assistant", content=outcome.data["summary"], structured=outcome.data, mode=outcome.mode, provider=outcome.provider,
                        model=outcome.model, input_tokens=outcome.input_tokens, output_tokens=outcome.output_tokens)
    db.add(message)
    audit(db, "ai.analyst_reply", user=user, request=request, target_type="ai_conversation", target_id=conversation.id, mode=outcome.mode, provider=outcome.provider,
          input_tokens=outcome.input_tokens, output_tokens=outcome.output_tokens)
    db.commit()
    return message
