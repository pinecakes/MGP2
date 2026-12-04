from __future__ import annotations

import logging
import secrets
import threading
import time
from dataclasses import dataclass, replace
from typing import Dict, Optional

logger = logging.getLogger("mgp2.sessions")

SESSION_ID_BYTES = 16
SESSION_TIME_EXPIRY_ENABLED = False
MAX_TOKEN_LENGTH = 256

_MAX_TOKEN_LENGTH = MAX_TOKEN_LENGTH


@dataclass
class Session:
    session_id: str
    created_at: float
    last_seen_at: float
    user_id: Optional[str] = None
    role: Optional[str] = None
    invalidated: bool = False


class SessionStore:
    def __init__(self, token_bytes: int = SESSION_ID_BYTES) -> None:
        if token_bytes < 1:
            raise ValueError("token_bytes must be >= 1")
        self._token_bytes = token_bytes
        self._sessions: Dict[str, Session] = {}
        self._lock = threading.Lock()

    def create_session(
        self,
        user_id: Optional[str] = None,
        role: Optional[str] = None,
    ) -> Session:
        now = time.time()
        with self._lock:
            while True:
                token = secrets.token_urlsafe(self._token_bytes)
                if token not in self._sessions:
                    break
            session = Session(
                session_id=token,
                created_at=now,
                last_seen_at=now,
                user_id=user_id,
                role=role,
                invalidated=False,
            )
            self._sessions[token] = session
            logger.debug("session created")
            return replace(session)

    def validate(self, token: object) -> Optional[Session]:
        if not self._is_well_formed_token(token):
            return None
        with self._lock:
            session = self._sessions.get(token)
            if session is None or session.invalidated:
                return None
            session.last_seen_at = time.time()
            return replace(session)

    def get_valid_session(self, token: object) -> Optional[Session]:
        return self.validate(token)

    def is_valid(self, token: object) -> bool:
        return self.validate(token) is not None

    def invalidate(self, token: object) -> bool:
        if not self._is_well_formed_token(token):
            return False
        with self._lock:
            session = self._sessions.get(token)
            if session is None or session.invalidated:
                return False
            session.invalidated = True
            logger.debug("session invalidated")
            return True

    def conclude_session(self, token: object) -> bool:
        return self.invalidate(token)

    def invalidate_all_for_user(self, user_id: str) -> int:
        count = 0
        with self._lock:
            for session in self._sessions.values():
                if session.user_id == user_id and not session.invalidated:
                    session.invalidated = True
                    count += 1
        return count

    def prune_expired(self) -> int:
        return 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

    @staticmethod
    def _is_well_formed_token(token: object) -> bool:
        return isinstance(token, str) and bool(token) and len(token) <= _MAX_TOKEN_LENGTH
