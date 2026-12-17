# E-Catholic Parish Management API

A REST API for managing parishioners, parish events, and sacramental records. It is designed as the backend project for the ITLAD701 practical assessment and uses Python's standard library and SQLite, so no third-party packages are required.

## Problem and objectives

Parish information is often kept across paper registers and separate spreadsheets, making it difficult to find accurate parishioner details, coordinate events, and retrieve sacramental records. This API provides a shared, authenticated place to manage that information with role-based access.

**Intended users:** parish administrators and secretaries.

**Objectives:** centralize parish records; support CRUD operations for members, events, and sacraments; restrict access to authenticated staff; and document/test a deployable REST API.

## Requirements and setup

- Python 3.10 or newer
- SQLite (included with Python)

```bash
cd e-catholic-parish-api
cp .env.example .env
# Set a unique TOKEN_SECRET and initial administrator credentials in .env.
python app.py
```

The API listens on `http://127.0.0.1:8000` by default. The SQLite database is created at `parish.db` on first launch. The initial administrator is created from `ADMIN_EMAIL` and `ADMIN_PASSWORD` only when the user table is empty.

Run tests with `python -m unittest discover -s tests -v`. API documentation is available at `/docs` (Swagger UI) and `/openapi.json`; health check is `/health`.

## Database design

```mermaid
erDiagram
    USERS {
        integer id PK
        text email UK
        text password_hash
        text role
        text created_at
    }
    PARISHIONERS {
        integer id PK
        text first_name
        text last_name
        text email UK
        text phone
        text address
        text date_of_birth
        text created_at
        text updated_at
    }
    EVENTS {
        integer id PK
        text title
        text description
        text starts_at
        text location
        integer created_by FK
        text created_at
        text updated_at
    }
    SACRAMENTS {
        integer id PK
        integer parishioner_id FK
        text sacrament_type
        text celebrated_on
        text location
        text officiant
        text notes
        integer created_by FK
        text created_at
    }
    USERS ||--o{ EVENTS : creates
    USERS ||--o{ SACRAMENTS : records
    PARISHIONERS ||--o{ SACRAMENTS : receives
```

SQLite foreign-key enforcement is enabled. Parishioners referenced by sacramental records cannot be deleted until their records are removed.

## API conventions

All responses use JSON. Errors have the shape `{"error":{"code":"...","message":"..."}}`. List endpoints support `?limit=50&offset=0` (maximum limit 100). Times are ISO-8601 strings; dates are `YYYY-MM-DD`. All endpoints except `GET /health`, `GET /docs`, `GET /openapi.json`, and `POST /api/auth/login` require `Authorization: Bearer <token>`.

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/api/auth/login` | Public | Exchange email/password for a bearer token |
| GET | `/api/me` | Authenticated | Get the current account |
| POST | `/api/users` | Admin | Create an admin or secretary account (password must be at least 12 characters) |
| GET, POST | `/api/parishioners` | Authenticated / Admin or secretary | List / create parishioners |
| GET, PATCH, DELETE | `/api/parishioners/{id}` | Authenticated / Admin or secretary / Admin | Read / update / delete a parishioner |
| GET, POST | `/api/events` | Authenticated / Admin or secretary | List / create events |
| GET, PATCH, DELETE | `/api/events/{id}` | Authenticated / Admin or secretary / Admin | Read / update / delete an event |
| GET, POST | `/api/sacraments` | Authenticated / Admin or secretary | List / create sacramental records |
| GET, PATCH, DELETE | `/api/sacraments/{id}` | Authenticated / Admin or secretary / Admin | Read / update / delete a sacramental record |

`POST` returns `201`, successful reads/updates `200`, deletes `204`, invalid input `400`, missing authentication `401`, insufficient role `403`, missing records `404`, and duplicate email `409`.

Example:

```bash
curl -s http://127.0.0.1:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@parish.local","password":"change-this-password"}'
```

Use the returned `access_token` as `Authorization: Bearer <access_token>`. Then create a parishioner:

```bash
curl -X POST http://127.0.0.1:8000/api/parishioners \
  -H 'Authorization: Bearer <access_token>' \
  -H 'Content-Type: application/json' \
  -d '{"first_name":"Marie","last_name":"Uwimana","phone":"+250700000000"}'
```

## Security and production

Passwords are salted and hashed with PBKDF2-HMAC-SHA256. API tokens are HMAC-signed, expire after 8 hours, and use a secret from the environment. SQL statements are parameterized. Password hashes are never returned. Input fields, roles, dates, and pagination are validated. Secrets and initial credentials are configured through environment variables, not source code.

For production, set `HOST=0.0.0.0`, `PORT` as required, use a long random `TOKEN_SECRET`, set a unique administrator password, keep `.env` private, and terminate TLS with a trusted reverse proxy. Back up `parish.db` securely. SQLite is suitable for a small parish deployment; use a managed database and migrations before scaling to concurrent multi-parish operations.

Deployment requires a hosting provider/account and production secrets; this project is runnable locally but has not been deployed to a public URL.
