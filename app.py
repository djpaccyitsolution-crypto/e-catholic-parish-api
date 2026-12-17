import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


ROOT = os.path.dirname(os.path.abspath(__file__))


def load_dotenv():
    env_path = os.path.join(ROOT, ".env")
    try:
        with open(env_path, encoding="utf-8") as env_file:
            for line in env_file:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip()
                if value.startswith(("'", '"')) and value.endswith(value[0]):
                    value = value[1:-1]
                if key and key.replace("_", "").isalnum():
                    os.environ.setdefault(key, value)
    except FileNotFoundError:
        pass


load_dotenv()
DATABASE_PATH = os.environ.get("DATABASE_PATH", os.path.join(ROOT, "parish.db"))
TOKEN_SECRET = os.environ.get("TOKEN_SECRET", "")
TOKEN_TTL_SECONDS = 8 * 60 * 60
DB_LOCK = threading.RLock()

COLLECTIONS = {
    "parishioners": {
        "table": "parishioners",
        "fields": {
            "first_name": "text",
            "last_name": "text",
            "email": "email",
            "phone": "text",
            "address": "text",
            "date_of_birth": "date",
        },
        "required": ("first_name", "last_name"),
        "order": "last_name COLLATE NOCASE, first_name COLLATE NOCASE, id",
    },
    "events": {
        "table": "events",
        "fields": {
            "title": "text",
            "description": "text",
            "starts_at": "datetime",
            "location": "text",
        },
        "required": ("title", "starts_at"),
        "order": "starts_at, id",
    },
    "sacraments": {
        "table": "sacraments",
        "fields": {
            "parishioner_id": "positive_int",
            "sacrament_type": "sacrament_type",
            "celebrated_on": "date",
            "location": "text",
            "officiant": "text",
            "notes": "text",
        },
        "required": ("parishioner_id", "sacrament_type", "celebrated_on"),
        "order": "celebrated_on DESC, id DESC",
    },
}
SACRAMENT_TYPES = {"baptism", "confirmation", "eucharist", "marriage", "holy_orders", "anointing"}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect_db():
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DATABASE_PATH)), exist_ok=True)
    with DB_LOCK, connect_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'secretary')),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS parishioners (
                id INTEGER PRIMARY KEY,
                first_name TEXT NOT NULL,
                last_name TEXT NOT NULL,
                email TEXT UNIQUE COLLATE NOCASE,
                phone TEXT,
                address TEXT,
                date_of_birth TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT,
                starts_at TEXT NOT NULL,
                location TEXT,
                created_by INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sacraments (
                id INTEGER PRIMARY KEY,
                parishioner_id INTEGER NOT NULL REFERENCES parishioners(id) ON DELETE RESTRICT,
                sacrament_type TEXT NOT NULL CHECK(sacrament_type IN
                    ('baptism','confirmation','eucharist','marriage','holy_orders','anointing')),
                celebrated_on TEXT NOT NULL,
                location TEXT,
                officiant TEXT,
                notes TEXT,
                created_by INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sacraments_parishioner
                ON sacraments(parishioner_id, celebrated_on);
            """
        )
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
            password = os.environ.get("ADMIN_PASSWORD", "")
            if not email or not password:
                raise RuntimeError("Set ADMIN_EMAIL and ADMIN_PASSWORD to create the initial administrator.")
            if len(password) < 12:
                raise RuntimeError("ADMIN_PASSWORD must contain at least 12 characters.")
            validate_email(email)
            db.execute(
                "INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)",
                (email, hash_password(password), utc_now()),
            )


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return f"{base64.urlsafe_b64encode(salt).decode()}:{base64.urlsafe_b64encode(digest).decode()}"


def verify_password(password, stored_hash):
    try:
        salt_text, digest_text = stored_hash.split(":", 1)
        salt = base64.urlsafe_b64decode(salt_text)
        expected = base64.urlsafe_b64decode(digest_text)
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return hmac.compare_digest(actual, expected)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_token(user):
    header = b64url(b'{"alg":"HS256","typ":"JWT"}')
    payload = b64url(json.dumps({
        "sub": user["id"],
        "email": user["email"],
        "role": user["role"],
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }, separators=(",", ":")).encode())
    message = f"{header}.{payload}".encode("ascii")
    signature = hmac.new(TOKEN_SECRET.encode(), message, hashlib.sha256).digest()
    return f"{header}.{payload}.{b64url(signature)}"


def decode_token(token):
    try:
        header, payload, signature = token.split(".")
        message = f"{header}.{payload}".encode("ascii")
        expected = hmac.new(TOKEN_SECRET.encode(), message, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))):
            return None
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if claims.get("exp", 0) <= int(time.time()):
            return None
        return claims
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def validate_email(value):
    if not isinstance(value, str) or len(value) > 254 or not EMAIL_RE.fullmatch(value):
        raise ValueError("email must be a valid email address")
    return value.strip().lower()


def validate_value(name, kind, value):
    if kind == "text":
        if not isinstance(value, str) or len(value) > 5000:
            raise ValueError(f"{name} must be a string of at most 5000 characters")
        return value.strip() or None
    if kind == "email":
        return validate_email(value) if value not in (None, "") else None
    if kind == "positive_int":
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer")
        return value
    if kind == "sacrament_type":
        if value not in SACRAMENT_TYPES:
            raise ValueError(f"{name} must be one of: {', '.join(sorted(SACRAMENT_TYPES))}")
        return value
    if kind == "date":
        if not isinstance(value, str):
            raise ValueError(f"{name} must be an ISO date (YYYY-MM-DD)")
        try:
            return date.fromisoformat(value).isoformat()
        except ValueError as exc:
            raise ValueError(f"{name} must be an ISO date (YYYY-MM-DD)") from exc
    if kind == "datetime":
        if not isinstance(value, str):
            raise ValueError(f"{name} must be an ISO-8601 datetime")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError
            return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")
        except ValueError as exc:
            raise ValueError(f"{name} must be an ISO-8601 datetime with timezone") from exc
    raise ValueError(f"Unsupported field type: {kind}")


OPENAPI = {
    "openapi": "3.0.3",
    "info": {
        "title": "E-Catholic Parish Management API",
        "version": "1.0.0",
        "description": "Authenticated parishioner, event, and sacrament management.",
    },
    "servers": [{"url": "/"}],
    "components": {
        "securitySchemes": {
            "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
        }
    },
    "security": [{"BearerAuth": []}],
    "paths": {
        "/health": {"get": {"security": [], "responses": {"200": {"description": "Service is healthy"}}}},
        "/api/auth/login": {"post": {"security": [], "summary": "Log in", "responses": {"200": {"description": "Bearer token"}, "401": {"description": "Invalid credentials"}}}},
        "/api/me": {"get": {"summary": "Get current user", "responses": {"200": {"description": "Current user"}}}},
        "/api/users": {"post": {"summary": "Create a staff account (admin only)", "responses": {"201": {"description": "Staff account created"}, "403": {"description": "Admin role required"}}}},
        **{
            f"/api/{resource}": {
                "get": {"summary": f"List {resource}", "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 100}},
                    {"name": "offset", "in": "query", "schema": {"type": "integer", "minimum": 0}},
                ], "responses": {"200": {"description": f"Paginated {resource}"}}},
                "post": {"summary": f"Create {resource}", "responses": {"201": {"description": f"Created {resource}"}, "400": {"description": "Invalid input"}}},
            }
            for resource in COLLECTIONS
        },
        **{
            f"/api/{resource}/{{id}}": {
                "get": {"summary": f"Get {resource} by ID", "responses": {"200": {"description": "Record"}, "404": {"description": "Not found"}}},
                "patch": {"summary": f"Update {resource}", "responses": {"200": {"description": "Updated record"}, "400": {"description": "Invalid input"}}},
                "delete": {"summary": f"Delete {resource}", "responses": {"204": {"description": "Deleted"}, "403": {"description": "Admin role required"}}},
            }
            for resource in COLLECTIONS
        },
    },
}


class APIHandler(BaseHTTPRequestHandler):
    server_version = "ParishAPI/1.0"

    def log_message(self, fmt, *args):
        print(f"{self.log_date_time_string()} {self.address_string()} {fmt % args}")

    def send_json(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def error(self, status, code, message):
        self.send_json(status, {"error": {"code": code, "message": message}})

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length")
        if length < 1 or length > 1_000_000:
            raise ValueError("Request body must be between 1 byte and 1 MB")
        if "application/json" not in self.headers.get("Content-Type", ""):
            raise ValueError("Content-Type must be application/json")
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Request body must contain valid JSON") from exc
        if not isinstance(value, dict):
            raise ValueError("JSON request body must be an object")
        return value

    def authenticated_user(self):
        authorization = self.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return None
        claims = decode_token(authorization[7:].strip())
        if not claims:
            return None
        with DB_LOCK, connect_db() as db:
            user = db.execute("SELECT id, email, role FROM users WHERE id = ?", (claims.get("sub"),)).fetchone()
        if user is None or user["role"] != claims.get("role"):
            return None
        return dict(user)

    def require_role(self, user, roles):
        if user["role"] not in roles:
            self.error(403, "forbidden", "Your account does not have permission to perform this action.")
            return False
        return True

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PATCH(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/health" and self.command == "GET":
            self.send_json(200, {"status": "ok"})
            return
        if path == "/openapi.json" and self.command == "GET":
            self.send_json(200, OPENAPI)
            return
        if path == "/docs" and self.command == "GET":
            page = b'<!doctype html><html><head><title>Parish API docs</title></head><body><div id="swagger-ui"></div><script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>SwaggerUIBundle({url:"/openapi.json",dom_id:"#swagger-ui"})</script></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(page)
            return
        if path == "/api/auth/login" and self.command == "POST":
            self.login()
            return

        user = self.authenticated_user()
        if user is None:
            self.error(401, "unauthorized", "A valid bearer token is required.")
            return
        if path == "/api/me" and self.command == "GET":
            self.send_json(200, user)
            return
        if path == "/api/users" and self.command == "POST":
            self.create_user(user)
            return

        match = re.fullmatch(r"/api/(parishioners|events|sacraments)(?:/(\d+))?", path)
        if match:
            resource, record_id = match.groups()
            self.collection_request(resource, int(record_id) if record_id else None, parsed.query, user)
            return
        self.error(404, "not_found", "Endpoint not found.")

    def login(self):
        try:
            body = self.read_json()
            email = validate_email(body.get("email"))
            password = body.get("password")
            if not isinstance(password, str) or not password:
                raise ValueError("password is required")
        except ValueError as exc:
            self.error(400, "validation_error", str(exc))
            return
        with DB_LOCK, connect_db() as db:
            user = db.execute(
                "SELECT id, email, password_hash, role FROM users WHERE email = ? COLLATE NOCASE",
                (email,),
            ).fetchone()
        if user is None or not verify_password(password, user["password_hash"]):
            self.error(401, "invalid_credentials", "Email or password is incorrect.")
            return
        self.send_json(200, {"access_token": issue_token(user), "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS})

    def create_user(self, acting_user):
        if not self.require_role(acting_user, {"admin"}):
            return
        try:
            body = self.read_json()
            email = validate_email(body.get("email"))
            password = body.get("password")
            role = body.get("role")
            if not isinstance(password, str) or len(password) < 12:
                raise ValueError("password must contain at least 12 characters")
            if role not in {"admin", "secretary"}:
                raise ValueError("role must be admin or secretary")
        except ValueError as exc:
            self.error(400, "validation_error", str(exc))
            return
        try:
            with DB_LOCK, connect_db() as db:
                cursor = db.execute(
                    "INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (email, hash_password(password), role, utc_now()),
                )
                created = db.execute(
                    "SELECT id, email, role, created_at FROM users WHERE id = ?",
                    (cursor.lastrowid,),
                ).fetchone()
            self.send_json(201, dict(created))
        except sqlite3.IntegrityError:
            self.error(409, "conflict", "A user with that email already exists.")

    def collection_request(self, resource, record_id, query_string, user):
        spec = COLLECTIONS[resource]
        if self.command == "GET":
            self.list_records(resource, spec, record_id, query_string)
            return
        if self.command in ("POST", "PATCH"):
            if not self.require_role(user, {"admin", "secretary"}):
                return
            self.write_record(resource, spec, record_id, user)
            return
        if self.command == "DELETE":
            if not self.require_role(user, {"admin"}):
                return
            if record_id is None:
                self.error(405, "method_not_allowed", "DELETE requires a record ID.")
                return
            self.delete_record(spec, record_id)
            return
        self.error(405, "method_not_allowed", "HTTP method is not supported for this endpoint.")

    def list_records(self, resource, spec, record_id, query_string):
        with DB_LOCK, connect_db() as db:
            if record_id is not None:
                row = db.execute(f"SELECT * FROM {spec['table']} WHERE id = ?", (record_id,)).fetchone()
                if row is None:
                    self.error(404, "not_found", f"{resource[:-1].capitalize()} not found.")
                else:
                    self.send_json(200, dict(row))
                return
            params = parse_qs(query_string, strict_parsing=False)
            try:
                limit = int(params.get("limit", ["50"])[0])
                offset = int(params.get("offset", ["0"])[0])
                if not 1 <= limit <= 100 or offset < 0:
                    raise ValueError
            except ValueError:
                self.error(400, "validation_error", "limit must be 1-100 and offset must be zero or greater.")
                return
            rows = db.execute(
                f"SELECT * FROM {spec['table']} ORDER BY {spec['order']} LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = db.execute(f"SELECT COUNT(*) FROM {spec['table']}").fetchone()[0]
        self.send_json(200, {"data": [dict(row) for row in rows], "pagination": {"limit": limit, "offset": offset, "total": total}})

    def write_record(self, resource, spec, record_id, user):
        try:
            body = self.read_json()
            if record_id is None:
                unknown = set(body) - set(spec["fields"])
                if unknown:
                    raise ValueError(f"Unknown field(s): {', '.join(sorted(unknown))}")
                missing = [field for field in spec["required"] if field not in body]
                if missing:
                    raise ValueError(f"Required field(s): {', '.join(missing)}")
            elif not body:
                raise ValueError("At least one field is required for an update")
            if set(body) - set(spec["fields"]):
                raise ValueError(f"Unknown field(s): {', '.join(sorted(set(body) - set(spec['fields'])))}")
            values = {name: validate_value(name, spec["fields"][name], value) for name, value in body.items()}
            if resource == "sacraments" and "parishioner_id" in values:
                with DB_LOCK, connect_db() as db:
                    if not db.execute("SELECT 1 FROM parishioners WHERE id = ?", (values["parishioner_id"],)).fetchone():
                        raise ValueError("parishioner_id does not identify an existing parishioner")
        except ValueError as exc:
            self.error(400, "validation_error", str(exc))
            return

        now = utc_now()
        try:
            with DB_LOCK, connect_db() as db:
                if record_id is None:
                    data = {**values, "created_at": now}
                    if resource in ("parishioners", "events"):
                        data["updated_at"] = now
                    if resource in ("events", "sacraments"):
                        data["created_by"] = user["id"]
                    columns = list(data)
                    placeholders = ", ".join("?" for _ in columns)
                    cursor = db.execute(
                        f"INSERT INTO {spec['table']} ({', '.join(columns)}) VALUES ({placeholders})",
                        [data[key] for key in columns],
                    )
                    saved = db.execute(f"SELECT * FROM {spec['table']} WHERE id = ?", (cursor.lastrowid,)).fetchone()
                    status = 201
                else:
                    exists = db.execute(f"SELECT 1 FROM {spec['table']} WHERE id = ?", (record_id,)).fetchone()
                    if not exists:
                        self.error(404, "not_found", f"{resource[:-1].capitalize()} not found.")
                        return
                    if resource in ("parishioners", "events"):
                        values["updated_at"] = now
                    assignments = ", ".join(f"{key} = ?" for key in values)
                    db.execute(
                        f"UPDATE {spec['table']} SET {assignments} WHERE id = ?",
                        [*values.values(), record_id],
                    )
                    saved = db.execute(f"SELECT * FROM {spec['table']} WHERE id = ?", (record_id,)).fetchone()
                    status = 200
            self.send_json(status, dict(saved))
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed" in str(exc):
                self.error(409, "conflict", "A record with that email already exists.")
            elif "FOREIGN KEY constraint failed" in str(exc):
                self.error(409, "conflict", "This record is referenced by another parish record.")
            else:
                self.error(400, "invalid_record", "The record violates a database constraint.")

    def delete_record(self, spec, record_id):
        try:
            with DB_LOCK, connect_db() as db:
                cursor = db.execute(f"DELETE FROM {spec['table']} WHERE id = ?", (record_id,))
                if cursor.rowcount == 0:
                    self.error(404, "not_found", "Record not found.")
                    return
            self.send_json(204)
        except sqlite3.IntegrityError:
            self.error(409, "conflict", "Cannot delete a parishioner who has sacramental records.")


def main():
    if not TOKEN_SECRET or TOKEN_SECRET == "replace-with-a-long-random-secret-before-running":
        raise RuntimeError("Set TOKEN_SECRET to a unique random value of at least 32 characters.")
    if len(TOKEN_SECRET) < 32:
        raise RuntimeError("TOKEN_SECRET must contain at least 32 characters.")
    init_db()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((host, port), APIHandler)
    print(f"E-Catholic Parish API listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
