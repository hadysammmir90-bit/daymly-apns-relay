# daymly-apns-relay
Sends Apple Wallet pass-update pushes for Daymly.

Env vars (Vercel → Settings → Environment Variables):
- `APPLE_PASS_P12_BASE64` — same value as in Lovable
- `RELAY_SECRET` — shared secret; Daymly sends it in the `x-relay-key` header

`POST /api/push` with `{ "tokens": ["<apns push token>", ...] }` → `{ results: [{ token, status, reason }] }`.
`GET /api/push` → `{ ok, configured }`.
