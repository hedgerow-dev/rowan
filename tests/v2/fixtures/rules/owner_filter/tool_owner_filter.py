from django.db.models import Q
from django.shortcuts import get_list_or_404, get_object_or_404
from langchain_core.tools import tool
from mcp.server.fastmcp import FastMCP
from sqlalchemy import and_, select

mcp = FastMCP("notes")


@tool
def search_notes(
    db, Note, notes, owner_id: str, tenant_id: str, user_ids: list[str], assigned_to_user_id: str
):
    a = db.query(Note).filter_by(owner_id=owner_id).all()  # expect: tool_param
    b = db.execute(select(Note).where(Note.tenant_id == tenant_id)).all()  # expect: tool_param
    c = db.query(Note).filter(Note.user_id.in_(user_ids)).all()  # expect: tool_param
    d = db.execute(select(notes).where(notes.c.owner_id == owner_id)).all()  # expect: tool_param
    e = db.query(Note).filter(and_(Note.active == True, owner_id == Note.owner_id)).all()  # expect: tool_param
    f = db.query(Note).filter(notes.c["owner_id"] == owner_id).all()  # expect: tool_param
    g = db.query(Note).filter(Note.assigned_to_user_id == assigned_to_user_id).all()  # expect: tool_param
    h = Note.objects.filter(Q(owner_id=owner_id))  # expect: tool_param
    i = Note.objects.exclude(project__owner_id__in=user_ids)  # expect: tool_param
    return a, b, c, d, e, f, g, h, i


@mcp.tool()
def fetch_note(Note, owner_id: str):
    return (
        get_object_or_404(Note, id=1, owner_id=owner_id),  # expect: tool_param
        get_list_or_404(Note, owner_id=owner_id),  # expect: tool_param
    )
