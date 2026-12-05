# MGP2 SSM - Team ZAP

**Team ZAP:** ***Z***ephryn Davis, ***A***sher Beach, ***P***ine Schneider

We've built a small web service where users can keep private records. It uses server-side session management to link authentication to authorization. Our service supports the following three roles:

- **Visitor**
- **User**
- **Admin**

**Spec doc (QAS + Reqs):**
['Specifications.pdf'](Specifications.pdf)

---

## Setup and run

**Requirements:** Python 3.8 or newer

From the project folder:

python app.py

**URL: http://localhost:8000**

The server prints `mgp2 listening on http://localhost:8000` when it's ready. Stop it with Ctrl+C

All data is kept in memory. **Restarting the server resets every account, record and session to the seeded state specified below.**

| Username | Password | Role | Seeded records |
|----------|----------|------|----------------|
| `user1`  | `user1`  | Standard user | 1, 2 |
| `user2`  | `user2`  | Standard user | 3, 4 |
| `admin`  | `admin`  | Administrator | 5 |

---

## How to use it

This is a JSON API with no web pages, so opening the localhost URL won't show you anything, you must interact via the terminal. Use `curl` or any HTTP client, e.g. Postman.

The session token is kept in an `HttpOnly` cookie called `session_id`. The curl examples below save it to a file called `jar` with `-c jar`  and send it back with `-b jar`.

### Walkthrough (macOS / Linux terminal)

```bash
# 1. Log in as user1 (saves the session cookie to "jar")
curl -c jar -H "Content-Type: application/json" \
     -d '{"username":"user1","password":"user1"}' http://localhost:8000/login

# 2. Check who you are
curl -b jar http://localhost:8000/session

# 3. List your records
curl -b jar http://localhost:8000/records

# 4. View your own record: 200
curl -b jar http://localhost:8000/records/1

# 5. Try user2's record: 403 Forbidden
curl -i -b jar http://localhost:8000/records/3

# 6. Try an admin-only route: 403 Forbidden, even with a forged role
curl -i -b jar -H "X-Role: admin" "http://localhost:8000/admin/users?role=admin"

# 7. Create, update and delete your own record
curl -b jar -H "Content-Type: application/json" -d '{"title":"New note","body":"hello"}' http://localhost:8000/records
curl -b jar -X PUT -H "Content-Type: application/json" -d '{"title":"Edited","body":"changed"}' http://localhost:8000/records/1
curl -b jar -X DELETE http://localhost:8000/records/2

# 8. Log out, then replay the old cookie: 401, the token no longer works
curl -b jar -X POST -H "Accept: application/json" http://localhost:8000/logout
curl -i -b jar -H "Accept: application/json" http://localhost:8000/records

# 9. Log in as admin and use admin operations
curl -c adminjar -H "Content-Type: application/json" \
     -d '{"username":"admin","password":"admin"}' http://localhost:8000/login
curl -b adminjar http://localhost:8000/records/3
curl -b adminjar http://localhost:8000/admin/users
curl -b adminjar -X DELETE http://localhost:8000/admin/users/user2
```

### Windows

Run the same commands in **Command Prompt (cmd)**, which has its own `curl`, with two changes:

- Drop the trailing `\` and put each command on one line.
- Wrap JSON in double quotes and escape the inner ones, for example:

```bat
curl -c jar -H "Content-Type: application/json" -d "{\"username\":\"user1\",\"password\":\"user1\"}" http://localhost:8000/login
```

In PowerShell, type `curl.exe` instead of `curl`.

### Response codes

| Code | Meaning |
|------|---------|
| 200 / 201 | Allowed |
| 400 | Malformed request (bad JSON, missing title, field too long, 64 * 1084 bytes) |
| 401 | Not logged in, or the session has ended |
| 303 → `/login` | Not logged in |
| 403 | Logged in, but not allowed to do this |
| 404 | No such record, user or route |
| 405 | Route exists but doesn't support that method |
| 500 | Internal error. The client sees only a generic message; details go to the server log |

---

## Roles

| Role | How it's identified | Allowed | Denied |
|---|---|---|---|
| Anonymous visitor | No valid session, or a session with no user attached | `POST /login`, `GET /session` (reports "unauthenticated") | Every protected operation (401 / redirect to `/login`) |
| Standard user | Session with `role = "user"` | View, create, update and delete their own records | Other users' records (403); all `/admin` routes (403) |
| Administrator | Session with `role = "admin"` | Everything a standard user can do, on any user's records, plus `/admin` routes | Deleting their own account (400) |

A user's role is copied from the user directory into the **server-side session** at login. Authorization reads the role only from that session. A role in a URL parameter, JSON body, cookie or header is never read.

## Routes

| | Method and route | Body | Who may use it |
|---|---|---|---|
| | `POST /login` | `{"username": "...", "password": "..."}` | Anyone |
| | `POST /logout` | — | Anyone |
| | `GET /session` | — | Anyone |
| | `GET /records` | — | Logged in |
| | `POST /records` | `{"title": "...", "body": "..."}` | Logged in (the owner is always the caller) |
| **P1** | `GET /records/<id>` | — | Record owner or admin |
| **P2** | `PUT /records/<id>` | `{"title": "...", "body": "..."}` | Record owner or admin |
| **P2** | `DELETE /records/<id>` | — | Record owner or admin |
| **P3** | `GET /admin/users` | — | Admin only |
| **P3** | `DELETE /admin/users/<username>` | — | Admin only (also logs that user out everywhere) |

---

## Where each security requirement is enforced

Requirement numbers match the specifications document.

| Req | Requirement (short) | Enforced in |
|---|---|---|
| R1 | A concluded session's token is rejected | `app.py` `_handle_logout()` calls `SessionStore.invalidate()` in `sessions.py`; `SessionStore.validate()` rejects invalidated tokens, so a replayed token is treated as anonymous |
| R2 | No input to the authentication system can crash it | `auth.py` `AuthenticationSystem.authenticate()` catches every exception, logs it and returns an error outcome; the client sees only "error has occurred" |
| R3 | No input or internal error can crash the application | `app.py` `handle_one_request()` and `_dispatch()` catch every exception, log the details and send "a general error occurred"; path length, cookie length, token length and body size are all capped |
| R4 | Users can only access their own records | `authz.py` `require_owner_or_admin()`, called by `_load_record_for()` in `protected.py` for every P1/P2 request; violations return 403 and are logged |
| R5 | Role comes only from the server-side session | `authz.py` `principal_from_session()` builds the user's identity from the validated `Session` only; unknown roles fail closed |
| R6 | Standard users get 403 on admin-only operations | `authz.py` `require_role()`, called at the top of each P3 handler in `protected.py`; violations return 403 and are logged |
| R7 | Anonymous requests never reach protected data | `protected.py` `ProtectedRouter.dispatch()` returns 401 / redirects to login before any handler runs |

### Security logging

The server writes its log to the terminal it's running in. Every refused request produces a line like:

```
WARNING mgp2.authz ACCESS_VIOLATION type=ownership user_id=user1 role=user method=GET path=/records/3 resource=record:3 owner_id=user2
WARNING mgp2.authz ACCESS_VIOLATION type=role user_id=user1 role=user method=GET path=/admin/users required_role=admin
```

Unexpected errors are logged with a full traceback there too, while the client only ever sees a generic message.

## Session design

- **Session IDs** come from Python's `secrets` module (`secrets.token_urlsafe(16)`).
- **Server-side store:** sessions live in memory in `SessionStore` (`sessions.py`), guarded by a lock for concurrent requests.
- **Cookie:** `session_id`, set with `HttpOnly`, `SameSite=Lax` and `Path=/`. `Secure` is off because the app runs on plain `http://localhost`.
- **Login** discards any session the client already had and issues a new token, which protects against session fixation.
- **Logout** marks the session invalid on the server and clears the cookie.
- **Deleting a user** (admin) invalidates every session that user has.
- **State-changing routes** use only POST, PUT and DELETE, never GET, so with `SameSite=Lax` another website cannot make a logged-in browser send them.

## Project layout

```
app.py         HTTP server, request loop, error handling, login/logout, routing
auth.py        authentication: reads the session cookie and validates the token
sessions.py    server-side session store (create, validate, invalidate)
authz.py       authorization: roles, ownership and admin-only checks, violation logging
protected.py   protected operations (records and admin routes)
resources.py   in-memory users (hashed passwords) and records, with seed data
```

