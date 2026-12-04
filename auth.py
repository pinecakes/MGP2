from __future__ import annotations

import logging
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from typing import Optional

from sessions import Session, SessionStore

logger = logging.getLogger("mgp2.auth")

SESSION_COOKIE_NAME = "session_id"
MAX_COOKIE_HEADER_LENGTH = 8192
MAX_TOKEN_LENGTH = 256


@dataclass
class AuthOutcome:
    authenticated: bool
    session: Optional[Session] = None
    error: bool = False

    @classmethod
    def anonymous(cls) -> "AuthOutcome":
        return cls(authenticated=False, session=None, error=False)


def extract_session_token(cookie_header: Optional[str]) -> Optional[str]:
    if not cookie_header or not isinstance(cookie_header, str):
        return None
    if len(cookie_header) > MAX_COOKIE_HEADER_LENGTH:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except (CookieError, ValueError, TypeError):
        return None
    except BaseException:
        logger.debug("could not parse Cookie header", exc_info=True)
        return None
    morsel = cookie.get(SESSION_COOKIE_NAME)
    if morsel is None:
        return None
    value = morsel.value
    if not value or len(value) > MAX_TOKEN_LENGTH:
        return None
    return value


class AuthenticationSystem:
    def __init__(self, session_store: SessionStore) -> None:
        self.session_store = session_store

    def authenticate(self, cookie_header: Optional[str]) -> AuthOutcome:
        try:
            token = extract_session_token(cookie_header)
            if not token:
                return AuthOutcome.anonymous()
            session = self.session_store.validate(token)
            if session is None:
                return AuthOutcome.anonymous()
            return AuthOutcome(authenticated=True, session=session)
        except BaseException:
            logger.exception("authentication system error")
            return AuthOutcome(authenticated=False, session=None, error=True)

    def authenticate_request(self, cookie_header: Optional[str]) -> AuthOutcome:
        return self.authenticate(cookie_header)
