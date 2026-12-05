from __future__ import annotations
import logging
from dataclasses import dataclass
from typing import Optional
from sessions import Session

logger = logging.getLogger("mgp2.authz")

ROLE_USER = "user"
ROLE_ADMIN = "admin"
VALID_ROLES = frozenset({ROLE_USER, ROLE_ADMIN})

@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

class Forbidden(Exception):
    """This is the pit we banish evil-doers to"""
    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(kind)
        self.kind = kind
        self.detail = detail

def principal_from_session(session: Optional[Session]) -> Optional[Principal]:
    if session is None or session.invalidated or not session.user_id:
        return None
    if session.role not in VALID_ROLES:
        logger.warning(
            "ACCESS_VIOLATION type=bad_role user_id=%s role=%r",
            session.user_id,
            session.role,
        )
        return None
    return Principal(user_id=session.user_id, role=session.role)

def require_role(principal: Principal, role: str) -> None:
    if principal.role != role:
        raise Forbidden("role", f"required_role={role}")

def require_owner_or_admin(principal: Principal, owner_id: str, resource: str) -> None:
    if principal.is_admin or principal.user_id == owner_id:
        return
    raise Forbidden("ownership", f"resource={resource} owner_id={owner_id}")

def log_violation(principal: Optional[Principal], method: str, path: str, err: Forbidden) -> None:
    logger.warning(
        "ACCESS_VIOLATION type=%s user_id=%s role=%s method=%s path=%s %s",
        err.kind,
        principal.user_id if principal else None,
        principal.role if principal else None,
        method,
        path,
        err.detail,
    )