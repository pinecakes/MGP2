from __future__ import annotations

import json
import logging
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlsplit

from auth import AuthenticationSystem, extract_session_token
from sessions import Session, SessionStore
from protected import ProtectedRouter
from resources import seeded_stores

logger = logging.getLogger("mgp2.app")

APP_NAME = "mgp2"
HOST = "127.0.0.1"
PORT = 8000
BASE_URL = f"http://localhost:{PORT}"

SESSION_ID_BYTES = 16
SESSION_COOKIE_NAME = "session_id"
SESSION_COOKIE_PATH = "/"
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = False
PUBLIC_SESSION_CREATION_ROUTE = False

LOGOUT_PATH = "/logout"
SESSION_STATUS_PATH = "/session"
LOGIN_REDIRECT_PATH = "/login"
LOGIN_PATH = "/login"
MAX_BODY_BYTES = 64 * 1024
API_UNAUTHENTICATED_STATUS = 401

AUTH_ERROR_MESSAGE = "error has occurred"
GENERAL_ERROR_MESSAGE = "a general error occurred"

MAX_TOKEN_LENGTH = 256
MAX_COOKIE_HEADER_LENGTH = 8192
MAX_PATH_LENGTH = 4096

LOG_LEVEL = "INFO"


def session_cookie_header(session_id: str) -> str:
    parts = [
        f"{SESSION_COOKIE_NAME}={session_id}",
        f"Path={SESSION_COOKIE_PATH}",
        f"SameSite={SESSION_COOKIE_SAMESITE}",
    ]
    if SESSION_COOKIE_HTTPONLY:
        parts.append("HttpOnly")
    if SESSION_COOKIE_SECURE:
        parts.append("Secure")
    return "; ".join(parts)


def clear_session_cookie_header() -> str:
    parts = [
        f"{SESSION_COOKIE_NAME}=",
        f"Path={SESSION_COOKIE_PATH}",
        f"SameSite={SESSION_COOKIE_SAMESITE}",
        "Max-Age=0",
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ]
    if SESSION_COOKIE_HTTPONLY:
        parts.append("HttpOnly")
    if SESSION_COOKIE_SECURE:
        parts.append("Secure")
    return "; ".join(parts)


class Application:
    def __init__(self) -> None:
        self.session_store = SessionStore(SESSION_ID_BYTES)
        self.auth = AuthenticationSystem(self.session_store)
        self.users, self.records = seeded_stores()
        self.router = ProtectedRouter(self.users, self.records, self.session_store)

    def create_session(
        self,
        user_id: Optional[str] = None,
        role: Optional[str] = None,
    ) -> Session:
        return self.session_store.create_session(user_id=user_id, role=role)

    def session_cookie(self, session_id: str) -> str:
        return session_cookie_header(session_id)


class SessionHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, app: Application) -> None:
        super().__init__(server_address, RequestHandlerClass)
        self.app = app

    def handle_error(self, request, client_address) -> None:
        logger.exception("socket-level request error from %s", client_address)


def make_handler(app: Application) -> type:
    class Handler(BaseHTTPRequestHandler):
        server_version = APP_NAME
        sys_version = ""

        def handle_one_request(self) -> None:
            try:
                super().handle_one_request()
            except BrokenPipeError:
                logger.debug("client disconnected", exc_info=True)
            except ConnectionResetError:
                logger.debug("connection reset", exc_info=True)
            except BaseException:
                logger.exception("unhandled error in request loop")
                self._safe_send_error(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    GENERAL_ERROR_MESSAGE,
                )

        def do_GET(self) -> None:      self._dispatch("GET")
        def do_POST(self) -> None:     self._dispatch("POST")
        def do_PUT(self) -> None:      self._dispatch("PUT")
        def do_PATCH(self) -> None:    self._dispatch("PATCH")
        def do_DELETE(self) -> None:   self._dispatch("DELETE")
        def do_HEAD(self) -> None:     self._dispatch("HEAD")
        def do_OPTIONS(self) -> None:  self._dispatch("OPTIONS")

        def _dispatch(self, method: str) -> None:
            try:
                self._route(method)
            except BrokenPipeError:
                logger.debug("client disconnected", exc_info=True)
            except ConnectionResetError:
                logger.debug("connection reset", exc_info=True)
            except BaseException:
                logger.exception("unhandled error processing request")
                self._safe_send_error(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    GENERAL_ERROR_MESSAGE,
                )

        def _route(self, method: str) -> None:
            try:
                raw_path = self.path if isinstance(self.path, str) else ""
                if len(raw_path) > MAX_PATH_LENGTH:
                    self._send_error(HTTPStatus.BAD_REQUEST, GENERAL_ERROR_MESSAGE)
                    return
                path = urlsplit(raw_path).path or "/"
            except BaseException:
                logger.exception("could not parse request target")
                self._send_error(HTTPStatus.BAD_REQUEST, GENERAL_ERROR_MESSAGE)
                return

            if method == "POST" and path == LOGOUT_PATH:
                self._handle_logout()
                return
            if method == "GET" and path == SESSION_STATUS_PATH:
                self._handle_session_status()
                return
            if method == "HEAD" and path == SESSION_STATUS_PATH:
                self._handle_session_status(head_only=True)
                return
            if method == "POST" and path == LOGIN_PATH:
                self._handle_login()
                return
            if self._app().router.is_protected_path(path):
                self._handle_protected(method, path)
                return

            self._send_error(HTTPStatus.NOT_FOUND, "not found")

        def _read_json_body(self):
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return None
            length = int(raw_length)
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("bad Content-Length")
            if length == 0:
                return None
            data = self.rfile.read(length)
            return json.loads(data.decode("utf-8"))
        
        def _handle_login(self) -> None:
            app = self._app()
            try:
                body = self._read_json_body()
            except ValueError:
                self._send_error(HTTPStatus.BAD_REQUEST, "invalid request body")
                return
            if not isinstance(body, dict):
                self._send_error(HTTPStatus.BAD_REQUEST, "invalid request body")
                return

            user = app.users.verify(body.get("username"), body.get("password"))
            if user is None:
                self._send_error(HTTPStatus.UNAUTHORIZED, "invalid username or password")
                return

            old_token = extract_session_token(self.headers.get("Cookie"))
            if old_token:
                app.session_store.invalidate(old_token)
            session = app.create_session(user_id=user.user_id, role=user.role)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "user_id": user.user_id, "role": user.role},
                extra_headers=[("Set-Cookie", app.session_cookie(session.session_id))],
            )

        def _handle_protected(self, method: str, path: str) -> None:
            app = self._app()
            outcome = app.auth.authenticate(self.headers.get("Cookie"))
            if outcome.error:
                self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, AUTH_ERROR_MESSAGE)
                return

            body = None
            if method in ("POST", "PUT", "PATCH"):
                try:
                    body = self._read_json_body()
                except ValueError:
                    self._send_error(HTTPStatus.BAD_REQUEST, "invalid request body")
                    return
            
            session = outcome.session if outcome.authenticated else None
            response = app.router.dispatch(method, path, session, body)
            if response is None:
                self._send_error(HTTPStatus.NOT_FOUND, "not found")
            elif response.unauthenticated:
                self._unauthenticated()
            else:
                self._send_json(
                    HTTPStatus(response.status),
                    response.body if response.body is not None else {},
                    extra_headers=response.headers,
                    head_only=(method == "HEAD"),
                )

        def _handle_logout(self) -> None:
            app = self._app()
            try:
                try:
                    token = extract_session_token(self.headers.get("Cookie"))
                except BaseException:
                    logger.exception("could not read session cookie on logout")
                    token = None

                try:
                    if token:
                        app.session_store.invalidate(token)
                except BaseException:
                    logger.exception("session invalidation failed")
                    self._send_error(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        GENERAL_ERROR_MESSAGE,
                    )
                    return

                extra_headers = [("Set-Cookie", clear_session_cookie_header())]
                if self._wants_json():
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True},
                        extra_headers=extra_headers,
                    )
                else:
                    self._send_redirect(
                        LOGIN_REDIRECT_PATH,
                        extra_headers=extra_headers,
                    )
            except BaseException:
                logger.exception("logout failed")
                self._safe_send_error(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    GENERAL_ERROR_MESSAGE,
                )

        def _handle_session_status(self, head_only: bool = False) -> None:
            app = self._app()
            try:
                outcome = app.auth.authenticate(self.headers.get("Cookie"))
            except BaseException:
                logger.exception("authentication error")
                self._safe_send_error(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    AUTH_ERROR_MESSAGE,
                )
                return

            if outcome.error:
                self._send_error(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    AUTH_ERROR_MESSAGE,
                )
                return

            if not outcome.authenticated or outcome.session is None:
                self._unauthenticated()
                return

            session = outcome.session
            body = {
                "authenticated": True,
                "user_id": session.user_id,
                "role": session.role,
            }
            self._send_json(HTTPStatus.OK, body, head_only=head_only)

        def _unauthenticated(self) -> None:
            if self._wants_json():
                self._send_json(
                    HTTPStatus(API_UNAUTHENTICATED_STATUS),
                    {"error": "unauthenticated"},
                )
            else:
                self._send_redirect(LOGIN_REDIRECT_PATH)

        def _app(self) -> Application:
            return self.server.app

        def _wants_json(self) -> bool:
            accept = self.headers.get("Accept", "") if self.headers else ""
            if not isinstance(accept, str):
                return False
            accept = accept.lower()
            return "application/json" in accept or "text/json" in accept

        def _send_json(
            self,
            status: HTTPStatus,
            obj,
            extra_headers=None,
            head_only: bool = False,
        ) -> None:
            try:
                body = json.dumps(obj).encode("utf-8")
            except (TypeError, ValueError):
                logger.exception("could not serialize response")
                body = json.dumps({"error": GENERAL_ERROR_MESSAGE}).encode("utf-8")
                status = HTTPStatus.INTERNAL_SERVER_ERROR
            self.send_response(status.value)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in (extra_headers or []):
                self.send_header(name, value)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_redirect(self, location: str, extra_headers=None) -> None:
            self.send_response(HTTPStatus.SEE_OTHER.value)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            for name, value in (extra_headers or []):
                self.send_header(name, value)
            self.end_headers()

        def _send_error(self, status: HTTPStatus, message: str) -> None:
            self._send_json(status, {"error": message})

        def _safe_send_error(self, status: HTTPStatus, message: str) -> None:
            try:
                self._send_error(status, message)
            except BaseException:
                logger.exception("failed to send error response")

        def log_message(self, format: str, *args) -> None:
            return

        def log_request(self, code="-", size="-") -> None:
            return

        def log_error(self, format: str, *args) -> None:
            return

    return Handler


def main() -> int:
    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, LOG_LEVEL, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        app = Application()
        handler = make_handler(app)
        server = SessionHTTPServer((HOST, PORT), handler, app)
        logger.info("%s listening on %s", APP_NAME, BASE_URL)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            logger.info("shutting down")
        finally:
            try:
                server.shutdown()
            except BaseException:
                pass
            try:
                server.server_close()
            except BaseException:
                pass
        return 0
    except BaseException:
        logger.exception("fatal error in main loop")
        sys.stderr.write(GENERAL_ERROR_MESSAGE + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
