from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass, replace
from typing import Dict, List, Optional

from authz import ROLE_ADMIN, ROLE_USER, VALID_ROLES

PBKDF2_ITERATIONS = 200_000
MAX_TITLE_LENGTH = 200
MAX_BODY_LENGTH = 5000

@dataclass(frozen=True)
class User:
    user_id: str
    role: str
    salt: bytes
    password_hash: bytes

def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)

class UserDirectory:

    def __init__(self) -> None:
        self._users: Dict[str, User] = {}
        self._lock = threading.Lock()
        self._dummy_salt = secrets.token_bytes(16)
        self._dummy_hash = _hash_password(secrets.token_urlsafe(16), self._dummy_salt)

    def add(self, user_id: str, password: str, role: str) -> None:
        if role not in VALID_ROLES:
            raise ValueError(f"unknown role {role!r}")
        salt = secrets.token_bytes(16)
        with self._lock:
            self._users[user_id] = User(user_id, role, salt, _hash_password(password, salt))

    def verify(self, user_id: object, password: object) -> Optional[User]:
        """Return the User if the credentials match, otherwise None."""
        if not isinstance(user_id, str) or not isinstance(password, str):
            return None
        if len(user_id) > 64 or len(password) > 256:
            return None
        with self._lock:
            user = self._users.get(user_id)
        if user is None:
            _hash_password(password, self._dummy_salt)
            return None
        if hmac.compare_digest(_hash_password(password, user.salt), user.password_hash):
            return user
        return None

    def get(self, user_id: str) -> Optional[User]:
        with self._lock:
            return self._users.get(user_id)

    def list(self) -> List[User]:
        with self._lock:
            return sorted(self._users.values(), key=lambda u: u.user_id)

    def delete(self, user_id: str) -> bool:
        with self._lock:
            return self._users.pop(user_id, None) is not None

@dataclass
class Record:
    record_id: int
    owner_id: str
    title: str
    body: str

    def to_json(self) -> dict:
        return {"id": self.record_id, "owner": self.owner_id, "title": self.title, "body": self.body}


class RecordStore:
    def __init__(self) -> None:
        self._records: Dict[int, Record] = {}
        self._next_id = 1
        self._lock = threading.Lock()

    def create(self, owner_id: str, title: str, body: str) -> Record:
        with self._lock:
            record = Record(self._next_id, owner_id, title, body)
            self._records[record.record_id] = record
            self._next_id += 1
            return replace(record)

    def get(self, record_id: int) -> Optional[Record]:
        with self._lock:
            record = self._records.get(record_id)
            return replace(record) if record else None

    def list(self, owner_id: Optional[str] = None) -> List[Record]:
        """All records, or only those owned by owner_id."""
        with self._lock:
            return [
                replace(r)
                for r in sorted(self._records.values(), key=lambda r: r.record_id)
                if owner_id is None or r.owner_id == owner_id
            ]

    def update(self, record_id: int, title: str, body: str) -> Optional[Record]:
        with self._lock:
            record = self._records.get(record_id)
            if record is None:
                return None
            record.title, record.body = title, body
            return replace(record)

    def delete(self, record_id: int) -> bool:
        with self._lock:
            return self._records.pop(record_id, None) is not None

    def delete_all_for_owner(self, owner_id: str) -> int:
        with self._lock:
            doomed = [rid for rid, r in self._records.items() if r.owner_id == owner_id]
            for rid in doomed:
                del self._records[rid]
            return len(doomed)

SEED_USERS = [
    ("user1", "user1", ROLE_USER),
    ("user2", "user2", ROLE_USER),
    ("admin", "admin", ROLE_ADMIN),
]

SEED_RECORDS = [
    ("user1", "User1 special numbers list", "1998, thirteen, 777"),
    ("user1", "User1 private note", "locker code: 1234"),
    ("user2", "User2 to do list", "Steal the moon, dentist, tour Quebec"),
    ("user2", "User2 private note", "Quebec is just Canada but French"),
    ("admin", "Admin note", "Computuh, genewate me a pwogwam, make no mistakes."),
]


def seeded_stores() -> "tuple[UserDirectory, RecordStore]":
    users = UserDirectory()
    for user_id, password, role in SEED_USERS:
        users.add(user_id, password, role)
    records = RecordStore()
    for owner, title, body in SEED_RECORDS:
        records.create(owner, title, body)
    return users, records