from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from authz import (
    ROLE_ADMIN,
    Forbidden,
    Principal,
    log_violation,
    principal_from_session,
    require_owner_or_admin,
    require_role,
)
from resources import MAX_BODY_LENGTH, MAX_TITLE_LENGTH, RecordStore, UserDirectory
from sessions import Session, SessionStore

@dataclass
class Response:
    status: int
    body: Optional[dict] = None
    unauthenticated: bool = False
    headers: List[Tuple[str, str]] = field(default_factory=list)

class BadRequest(Exception):
    pass

class _NotFound(Exception):
    pass

_RECORD = re.compile(r"^/records/([1-9][0-9]{0,17})$")
_ADMIN_USER = re.compile(r"^/admin/users/([A-Za-z0-9_.-]{1,64})$")

Handler = Callable[[Principal, Tuple[str, ...], Optional[dict]], Response]

class ProtectedRouter:
    def __init__(self, users: UserDirectory, records: RecordStore, sessions: SessionStore) -> None:
        self.users = users
        self.records = records
        self.sessions = sessions

    def is_protected_path(self, path: str) -> bool:
        return self._match(path) is not None

    def dispatch(
        self, method: str, path: str, session: Optional[Session], body: Optional[dict]
    ) -> Optional[Response]:
        """Handle a request. Returns None if the path is not one of ours."""
        matched = self._match(path)
        if matched is None:
            return None
        methods, params = matched

        principal = principal_from_session(session)
        if principal is None:
            return Response(401, unauthenticated=True)

        if not methods:
            return Response(404, {"error": "not found"})
        handler = methods.get(method)
        if handler is None:
            allow = ", ".join(sorted(methods))
            return Response(405, {"error": "method not allowed"}, headers=[("Allow", allow)])

        try:
            return handler(principal, params, body)
        except Forbidden as err:
            log_violation(principal, method, path, err)
            return Response(403, {"error": "forbidden"})
        except BadRequest as err:
            return Response(400, {"error": str(err)})
        except _NotFound:
            return Response(404, {"error": "not found"})

    def _match(self, path: str) -> Optional[Tuple[Dict[str, Handler], Tuple[str, ...]]]:
        if path == "/records":
            return {"GET": self.list_records, "POST": self.create_record}, ()
        m = _RECORD.match(path)
        if m:
            return {
                "GET": self.view_record,
                "PUT": self.update_record,
                "DELETE": self.delete_record,
            }, m.groups()
        if path == "/admin/users":
            return {"GET": self.admin_list_users}, ()
        m = _ADMIN_USER.match(path)
        if m:
            return {"DELETE": self.admin_delete_user}, m.groups()
        if path.startswith("/records/") or path.startswith("/admin/"):
            return {}, ()
        return None

    def list_records(self, p: Principal, _params, _body) -> Response:
        owner = None if p.is_admin else p.user_id
        return Response(200, {"records": [r.to_json() for r in self.records.list(owner)]})

    def create_record(self, p: Principal, _params, body) -> Response:
        title, text = _record_fields(body)
        record = self.records.create(p.user_id, title, text)
        return Response(201, {"record": record.to_json()})

    def view_record(self, p: Principal, params, _body) -> Response:
        record = self._load_record_for(p, params[0])
        return Response(200, {"record": record.to_json()})

    def update_record(self, p: Principal, params, body) -> Response:
        record = self._load_record_for(p, params[0])
        title, text = _record_fields(body)
        updated = self.records.update(record.record_id, title, text)
        if updated is None:
            return Response(404, {"error": "not found"})
        return Response(200, {"record": updated.to_json()})

    def delete_record(self, p: Principal, params, _body) -> Response:
        record = self._load_record_for(p, params[0])
        self.records.delete(record.record_id)
        return Response(200, {"ok": True})

    def _load_record_for(self, p: Principal, raw_id: str):
        record = self.records.get(int(raw_id))
        if record is None:
            raise _NotFound()
        require_owner_or_admin(p, record.owner_id, f"record:{record.record_id}")
        return record

    def admin_list_users(self, p: Principal, _params, _body) -> Response:
        require_role(p, ROLE_ADMIN)
        users = [
            {"user_id": u.user_id, "role": u.role, "records": len(self.records.list(u.user_id))}
            for u in self.users.list()
        ]
        return Response(200, {"users": users})

    def admin_delete_user(self, p: Principal, params, _body) -> Response:
        require_role(p, ROLE_ADMIN)
        target = params[0]
        if target == p.user_id:
            raise BadRequest("an admin cannot delete their own account")
        if not self.users.delete(target):
            return Response(404, {"error": "not found"})
        self.records.delete_all_for_owner(target)
        self.sessions.invalidate_all_for_user(target)
        return Response(200, {"ok": True})


def _record_fields(body: Optional[dict]) -> Tuple[str, str]:
    if not isinstance(body, dict):
        raise BadRequest("expected a JSON object")
    title, text = body.get("title"), body.get("body", "")
    if not isinstance(title, str) or not title.strip():
        raise BadRequest("title is required")
    if not isinstance(text, str):
        raise BadRequest("body must be a string")
    if len(title) > MAX_TITLE_LENGTH or len(text) > MAX_BODY_LENGTH:
        raise BadRequest("field too long")
    return title.strip(), text
