# MetaGuard

Reverse business: an API + middleware that tells site owners **AI bots from
humans**, with per-route policies and **verifiable receipts** (JWT-compatible
HMAC tokens the site owner can verify offline with their own signing secret).

Next.js 16 App Router · TypeScript strict · Drizzle + Turso · Tailwind 4 · Vercel.

## Use

```bash
curl -X POST https://<host>/verify \
  -H 'authorization: Bearer mg_<site>_<secret>' \
  -H 'content-type: application/json' \
  -d '{"behavioral":{"pointerMoves":14,"dwellMs":2100},"intervalMs":4000}'
# { "verdict": "human", "confidence": 0.87, "receipt_id": "…", "receipt": "…" }
```

- Provider inferred from nothing — the API key identifies the site.
- `receipt` verifies offline: `verifyReceiptOffline(receipt, signingSecret)`
  from `packages/middleware-js`, or online via `GET /verify/receipt`.
- Free 10k verifications/day, then $0.001 each (overage recorded per site;
  billing integration is v1).
- Rate limit: 300 verifications/min per key.

## Dashboard

`/dashboard` — email+password account. Sites CRUD, API key + signing secret
shown **once** at creation (hash/encrypted at rest), traffic breakdown
(human/bot/unknown), verifications log, receipts log. Users see only their
own sites (IDOR-tested).

## SDKs (vendored in-repo)

- `packages/middleware-js` — Node/Next middleware + `verifyReceiptOffline`
  (npm publish pending an npm token).
- `packages/laravel/MetaGuardMiddleware.php` — Laravel middleware
  (Packagist publish pending an account).

Detection heuristics are deliberately **not** documented publicly; they live
only in `src/lib/detect.ts` (UA patterns, browser-header consistency,
behavioral/interaction signals, request timing).

## Environment

`DATABASE_URL` (Turso) · `ENCRYPTION_KEY` (32-byte base64).

## Tests

`npm run typecheck && npm test` — 14 tests: detection heuristics, receipt
sign/verify/tamper/expiry + SDK offline verification, API key hashing, quota
accounting, IDOR isolation.

## Deploy

Vercel project `metaguard`; pushes to `main` auto-deploy via GitHub Actions
(project-scoped token). See docs/adr/ for the three architecture decisions.
