# verify-webhook.ts
# Next.js 15 Standard Webhooks HMAC SHA-256 Verifier (TypeScript)

Minimal, zero-dependency helper for verifying Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`) in **Next.js 15 App Router** without breaking raw-body hashing.

## Why this exists
Most webhook signature failures happen because `req.json()` parses the payload before verification. Always read `await req.text()` first and compare digests using `crypto.timingSafeEqual`.

## Quick Usage
1. Copy `verify-webhook.ts` into your Next.js App Router route handler.
2. Set `WEBHOOK_SECRET` in `.env.local`.
3. Call `verifyStandardWebhook(rawBody, headers, process.env.WEBHOOK_SECRET!)` before parsing JSON.

## Replay Protection
Rejects timestamps older than 5 minutes (300s) by default to block replay attacks.

---

### Want the full multi-tenant SaaS starter?
This verifier was extracted from **[CloudScale SaaS Engine](https://store.hcodel.in)** by Harvest Code Labs — a bootable Next.js 15 + React 19 + Drizzle PostgreSQL + Dodo Payments + Resend + Docker CI starter ($149 one-time license).
