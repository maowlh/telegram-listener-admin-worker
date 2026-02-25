# API Contract (Cloudflare Worker)

This document describes the current HTTP contract implemented by this worker for `/v1` routes, with focus on the interactive auth flow and session storage APIs.

## Security / required headers

All `/v1/*` endpoints require:

- `Authorization: Bearer <SESSIONS_API_TOKEN>`

If the header is missing, malformed, or token does not match `SESSIONS_API_TOKEN`, the worker returns `401 Unauthorized` (plain text body: `Unauthorized`).

Most JSON APIs also expect:

- `Content-Type: application/json`

## Base URL

Use your worker base URL, for example:

- `https://telegram-listener-admin-worker.<account>.workers.dev`

---

## Auth flow endpoints

### 1) `POST /v1/auth/start`

Starts Telegram login and sends the SMS/Telegram code.

#### Request body (JSON)

```json
{
  "phone": "+98912xxxxxxx",
  "account_id": "acct_123",
  "telegram_api_id": 123456,
  "telegram_api_hash": "optional_override_hash",
  "webhook_url": "https://router.example.com/tg/ingest",
  "webhook_enabled": true,
  "enabled": true,
  "allowed_chat_types": "group,supergroup,channel,private",
  "group_allowlist": "",
  "enrich_deep": true,
  "enrich_reply": false,
  "heavy_sender_resolve": true,
  "participants_limit": 200,
  "cache_ttl_ms": 600000
}
```

#### Required fields

- `phone` (string, non-empty)
- `account_id` (string, non-empty)
- `telegram_api_id` (number) OR env default `TELEGRAM_API_ID`
- `telegram_api_hash` (string) OR env default `TELEGRAM_API_HASH`

#### Success response `200`

`status` enum currently returned by this endpoint:

- `CODE_SENT`

```json
{
  "login_id": "lg_3f5f3b4f8e4f4f12",
  "status": "CODE_SENT",
  "expires_in": 600
}
```

#### Error responses

- `400`: `{"error":"phone_required"}`
- `400`: `{"error":"account_id_required"}`
- `400`: `{"error":"telegram_api_id_required"}`
- `400`: `{"error":"telegram_api_hash_required"}`
- `500`: `{"error":"send_code_failed"}`

#### Example curl

```bash
curl -X POST "$BASE_URL/v1/auth/start" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "phone": "+98912xxxxxxx",
    "account_id": "acct_123"
  }'
```

---

### 2) `POST /v1/auth/code`

Submits the login code.

#### Request body (JSON)

```json
{
  "login_id": "lg_3f5f3b4f8e4f4f12",
  "code": "12345"
}
```

#### Required fields

- `login_id` (string, non-empty)
- `code` (string, non-empty after trim)

#### Success response `200`

`status` enum currently returned by this endpoint:

- `PASSWORD_REQUIRED`
- `SIGNED_IN`

**When 2FA password is required:**

```json
{
  "status": "PASSWORD_REQUIRED",
  "hint": "my_hint"
}
```

**When signed in successfully:**

```json
{
  "status": "SIGNED_IN",
  "stored": true,
  "id": "acct_123",
  "version": 17,
  "preview_user": {
    "id": 123456789,
    "username": "example_user",
    "first_name": "Example",
    "last_name": "User"
  },
  "session_string": "1A...",
  "telegram_api_id": 123456,
  "telegram_api_hash": "***"
}
```

#### Error responses

- `400`: `{"error":"login_id_and_code_required"}`
- `404`: `{"error":"login_not_found"}`
- `409`: `{"error":"invalid_state","status":"..."}`
- `500`: `{"error":"sign_in_failed"}`

#### Example curl

```bash
curl -X POST "$BASE_URL/v1/auth/code" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "login_id": "lg_3f5f3b4f8e4f4f12",
    "code": "12345"
  }'
```

---

### 3) `POST /v1/auth/password`

Submits Telegram 2FA password after `PASSWORD_REQUIRED`.

#### Request body (JSON)

```json
{
  "login_id": "lg_3f5f3b4f8e4f4f12",
  "password": "my-2fa-password"
}
```

#### Required fields

- `login_id` (string, non-empty)
- `password` (string, non-empty)

#### Success response `200`

`status` enum currently returned by this endpoint:

- `SIGNED_IN`

```json
{
  "status": "SIGNED_IN",
  "stored": true,
  "id": "acct_123",
  "version": 18,
  "preview_user": {
    "id": 123456789,
    "username": "example_user",
    "first_name": "Example",
    "last_name": "User"
  },
  "session_string": "1A...",
  "telegram_api_id": 123456,
  "telegram_api_hash": "***"
}
```

#### Error responses

- `400`: `{"error":"login_id_and_password_required"}`
- `404`: `{"error":"login_not_found"}`
- `409`: `{"error":"invalid_state","status":"..."}`
- `500`: `{"error":"password_check_failed"}`

#### Example curl

```bash
curl -X POST "$BASE_URL/v1/auth/password" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "login_id": "lg_3f5f3b4f8e4f4f12",
    "password": "my-2fa-password"
  }'
```

---

### Related auth endpoint

#### `POST /v1/auth/cancel`

Cancels and clears an in-progress login session.

Request:

```json
{ "login_id": "lg_3f5f3b4f8e4f4f12" }
```

Response:

```json
{ "ok": true, "cancelled": true }
```

Error:

- `400`: `{"error":"login_id_required"}`

Example:

```bash
curl -X POST "$BASE_URL/v1/auth/cancel" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"login_id":"lg_3f5f3b4f8e4f4f12"}'
```

---

## Sessions storage endpoints

### `GET /v1/telegram/sessions`

Returns sharded sessions list.

#### Query params

- `shard` (default `0`, integer string)
- `total` (default `1`, integer string)
- `enabled` (default behavior is enabled-only; `enabled=false` includes disabled)

#### Success `200`

```json
{
  "version": 18,
  "sessions": [
    {
      "id": "acct_123",
      "account_id": "acct_123",
      "canonical_account_id": "acct_123",
      "telegram_api_id": 123456,
      "telegram_api_hash": "***",
      "session_string": "1A...",
      "enabled": true,
      "webhook_enabled": true,
      "disabled_reason": null,
      "webhook_url": "https://router.example.com/tg/ingest",
      "allowed_chat_types": "group,supergroup,channel,private",
      "group_allowlist": "",
      "enrich_deep": true,
      "enrich_reply": false,
      "heavy_sender_resolve": true,
      "participants_limit": 200,
      "cache_ttl_ms": 600000
    }
  ]
}
```

#### Errors

- `400`: `{"error":"invalid_shard_parameters"}`
- `400`: `{"error":"invalid_shard_range"}`
- `500`: `{"error":"internal_error"}`

#### Example curl

```bash
curl -X GET "$BASE_URL/v1/telegram/sessions?shard=0&total=1&enabled=true" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN"
```

---

### `POST /v1/telegram/sessions`

Create/update (upsert) a session record by `id`/`account_id`.

> Note: `PUT /v1/telegram/sessions` is **not implemented** in current worker code.

#### Request body (JSON)

Minimum create payload:

```json
{
  "id": "acct_123",
  "session_string": "1A...",
  "telegram_api_id": 123456,
  "telegram_api_hash": "optional-if-env-default-set"
}
```

Supported fields:

- `id` (string) and/or `account_id` (string)
- `phone` (string or null)
- `session_string` (string, required for create)
- `telegram_api_id` (number; fallback env default)
- `telegram_api_hash` (string/null; fallback env default)
- `webhook_url` (string or null)
- `webhook_enabled` (boolean)
- `enabled` (boolean)
- `disabled_reason` (string or null)
- `allowed_chat_types` (string)
- `group_allowlist` (string)
- `enrich_deep` (boolean)
- `enrich_reply` (boolean)
- `heavy_sender_resolve` (boolean)
- `participants_limit` (number)
- `cache_ttl_ms` (number)

#### Success `200`

```json
{ "ok": true, "id": "acct_123", "version": 19 }
```

#### Common errors

- `400`: `{"error":"invalid_json"}`
- `400`: `{"error":"id_required"}`
- `400`: `{"error":"account_id_mismatch"}`
- `400`: `{"error":"session_string_required"}`
- `400`: `{"error":"telegram_api_id_required"}`

#### Example curl

```bash
curl -X POST "$BASE_URL/v1/telegram/sessions" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "acct_123",
    "phone": "+98912xxxxxxx",
    "session_string": "1A...",
    "webhook_url": "https://router.example.com/tg/ingest",
    "enabled": true,
    "webhook_enabled": true
  }'
```

---

### Related session mutation endpoints

- `PATCH /v1/telegram/sessions/:id` – patch metadata fields
- `POST /v1/telegram/sessions/:id/enable` – enable account
- `POST /v1/telegram/sessions/:id/disable` – disable account (`reason` optional)
- `POST /v1/telegram/sessions/:id/webhook` – update webhook fields
- `DELETE /v1/telegram/sessions/:id` – remove account record

#### Example curl (PATCH)

```bash
curl -X PATCH "$BASE_URL/v1/telegram/sessions/acct_123" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"group_allowlist":"123,456","participants_limit":300}'
```

#### Example curl (enable)

```bash
curl -X POST "$BASE_URL/v1/telegram/sessions/acct_123/enable" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
```

#### Example curl (disable)

```bash
curl -X POST "$BASE_URL/v1/telegram/sessions/acct_123/disable" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"manual"}'
```

#### Example curl (webhook)

```bash
curl -X POST "$BASE_URL/v1/telegram/sessions/acct_123/webhook" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"webhook_enabled":false,"webhook_url":null}'
```

#### Example curl (delete)

```bash
curl -X DELETE "$BASE_URL/v1/telegram/sessions/acct_123" \
  -H "Authorization: Bearer $SESSIONS_API_TOKEN"
```

---

## KV key schema

The worker uses these KV keys/prefixes:

- Session record by account id:
  - key: `tgs:acct:<account_id>`
  - value: JSON `SessionRecord`
- Sessions index:
  - key: `sessions_index_v1`
  - value: JSON string array of account IDs
- Global version:
  - key: `tgs:version`
  - value: decimal string integer
- Login snapshot (post sign-in snapshot by login_id):
  - key: `tgs:login:<login_id>`
  - value: JSON snapshot (TTL applied)
- Login DO state (Durable Object storage key):
  - key: `login_state`
  - value: login runtime snapshot
- Rules by account id:
  - key: `auto_reply:rules:<account_id>`
  - value: rules JSON envelope
- Routes configuration:
  - key: `routes_config_v1`
  - value: routes JSON envelope

### Session record shape (`tgs:acct:<account_id>`)

```json
{
  "id": "acct_123",
  "account_id": "acct_123",
  "phone": "+98912xxxxxxx",
  "telegram_api_id": 123456,
  "telegram_api_hash": "***",
  "session_string": "1A...",
  "webhook_url": "https://router.example.com/tg/ingest",
  "webhook_enabled": true,
  "allowed_chat_types": "group,supergroup,channel,private",
  "group_allowlist": "",
  "enrich_deep": true,
  "enrich_reply": false,
  "heavy_sender_resolve": true,
  "participants_limit": 200,
  "cache_ttl_ms": 600000,
  "enabled": true,
  "disabled_reason": null,
  "created_at": 1730000000,
  "updated_at": 1730000000
}
```

---

## Other `/v1` routes currently implemented

- `GET /v1/telegram/rules/:id`
- `PUT /v1/telegram/rules/:id`
- `DELETE /v1/telegram/rules/:id`
- `GET /v1/routes`
- `GET /v1/routes/humanize-defaults`
- `PUT /v1/routes`
- `PATCH /v1/routes/:key`
- `GET /v1/debug/mapping`
- `POST /v1/admin/migrate-rules`

These are included in `docs/openapi.json` on a best-effort basis.
