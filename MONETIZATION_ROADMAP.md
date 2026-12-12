# Boo Monetization & Financial Ecosystem — Status and Roadmap

Last updated: 2026-12-12. This file is the hand-off document: what is DONE (and verified),
what is NOT done, and how to continue. Nothing here is claimed unless it exists in the repo.

## 0. Key architecture facts (audited)

- Backend: Express (ESM) in `server/`, deployed on Railway (`railway.toml`). Frontend: Vite/React in `client/`
  on Vercel (`vercel.json` rewrites `/p`, `/c`, `/g`, `/u`, `/api/og` to the backend). Android: Capacitor.
- Database: SQLite locally/tests, Postgres in production via `DATABASE_URL`. Production = Supabase project
  `zdtajtdueppkadhjqvgb`, app tables live in schema **`boo`** (not `public`).
- The app creates its tables at boot from `server/db/schema.sql` (`CREATE TABLE IF NOT EXISTS`). There is
  no migration runner yet. `server/db/adapter.js` auto-prefixes `boo.` only for tables listed in `BOO_TABLES`:
  **every new table must be added to that list.**
- Schema must stay portable (SQLite + Postgres): use `BIGINT` for money, TEXT timestamps, `ON CONFLICT`.
  Postgres returns BIGINT/SUM as strings → always wrap in `Number()`.
- Live data audit (read-only, 2026-12-12): 37 users, 50 posts, 14 wallets all ₦0, 188 legacy
  `wallet_transactions` (all COMPLETED), 0 subscriptions, 0 escrow payments, RLS on for 65 `boo` tables.
  => No real money exists yet; the ledger starts from zero. Do NOT convert legacy rows into ledger entries.
- Existing code to reuse: wallet routes in `server/routes/social.js` (~L4900-5400, sandbox deposit blocked in
  prod), creator-subscription route `/api/users/:id/subscribe` (pays from wallet, 30 days), `subscriptions`,
  `organization_affiliations`, `kyc_submissions`, `developer_apps`, `oauth_*`, `feature_flags`, `control_*`,
  `post_views`, `post_telemetry_events`, `post_performance_stats`, admin app in `admin/`, developer portal in
  `developer-portal/`.

## 1. DONE (committed to `main`)

| Item | Where | Verified |
|---|---|---|
| Share links use the public web origin, not Railway; Android App Links for `https://boosocial.app/p/:id` | `server/utils/urlSecurity.js`, `AndroidManifest.xml`, `MainActivity.java` | Reasoned only; not device-tested. Needs `assetlinks.json` on boosocial.app for no-prompt opening |
| Paystack wallet top-up (checkout redirect, return verification) | `server/routes/paystack.js`, `client/.../WalletPanel.tsx` | Not run against live Paystack |
| Signed webhook (HMAC-SHA512 on raw body), event dedupe table `payment_events` | `paystack.js` | Unit-level only; not exercised with real Paystack |
| Withdrawals via Paystack Transfers, reserve → settle/release | `paystack.js` | Not run live. Requires Transfers enabled + funded balance |
| Double-entry ledger (integer kobo, balanced postings, idempotent references, non-negative guard, integrity check) | `server/services/ledger.js`, `schema.sql` §20 | 8 passing tests (SQLite) |
| Admin settings w/ audit history: `premium_price_kobo`=300000 (₦3,000), `min_withdrawal_kobo`=1000000 (₦10,000) | `server/services/settings.js` | Tested |
| `GET /api/wallet/balances`, `GET/PUT /api/admin/finance/settings`, `GET /api/admin/finance/ledger-integrity` | `paystack.js` | Not covered by HTTP tests |
| Postgres hardening SQL (immutability triggers, balanced-at-commit trigger, RLS + REVOKE) | `server/db/migrations/001_ledger_hardening.postgres.sql` | **WRITTEN, NOT APPLIED** to live DB |

Test status: `cd server && npm test` → 21 pass / 0 fail (13 API + 8 ledger). Tests run on SQLite only.

## 2. Immediate next actions (before Phase 2)

1. **Rotate the Supabase DB password** (it was pasted in chat) and update `DATABASE_URL` on Railway.
2. Set Railway env: `PAYSTACK_SECRET_KEY` (live key). Optional later: `PAYSTACK_PUBLIC_KEY`, `PAYSTACK_WEBHOOK_SECRET`
   (code currently verifies webhooks with the secret key, which is what Paystack signs with).
3. Paystack dashboard → Live webhook URL = `https://boo-app-production-19b8f0cc.up.railway.app/api/paystack/webhook`
   (backend host, not Vercel). Enable Transfers; fund balance; whitelist Railway egress IP if IP whitelisting is on.
4. Deploy, so the app boot creates the §20 tables in `boo`. Then review and apply
   `001_ledger_hardening.postgres.sql` (Supabase MCP `apply_migration`, or SQL editor). Rollback notes are in the file.
5. Do a ₦1,000 live top-up, then a small withdrawal; check `/api/admin/finance/ledger-integrity` returns `ok: true`.
6. Host `https://boosocial.app/.well-known/assetlinks.json` (package `ng.boo.app` + signing SHA-256), rebuild Android.
7. Show reserved/pending/verified balances in `WalletPanel.tsx` using `/api/wallet/balances` (endpoint ready, UI not).
8. Add a real numbered migration runner (table `schema_migrations`) so future changes are versioned.
9. Known gaps in Phase 1: Paystack processing fees not booked; refunds not handled; HTTP-level tests for new
   endpoints; Postgres-backed concurrency test (SQLite serialises transactions).

## 3. Remaining phases

Rules for all phases: money in integer kobo; every money movement is a `ledger.postTransaction` with a unique
reference; server computes all prices/earnings; settings live in `app_settings` (extend `SETTING_DEFAULTS` +
validators in `settings.js`); admin actions need a recorded reason; add tests with every feature; no mock data.

### Phase 2 — Boo Premium
- Tables: `premium_plans`, `premium_subscriptions` (status, period, grace_until, paystack refs),
  `premium_events`, `entitlements` (user, key, source, expires_at, revoked_at).
- Price from `premium_price_kobo` (default ₦3,000). Flow: initialize → verify server-side (status, amount, currency,
  reference, user, product) → grant entitlement → ledger `DEBIT paystack_clearing / CREDIT boo_revenue`.
- Renewal, cancellation, failed payment, grace period, expiry job, refund (compensating ledger entries), restore.
- Recurring billing only if Paystack account supports Plans/Subscriptions — confirm in dashboard first;
  otherwise manual 30-day renewal with reminders.
- Premium must not grant identity verification. UI: Premium overview, checkout, manage, history.

### Phase 3 — Qualified views + automated earnings verification
- Client: `IntersectionObserver` + Page Visibility + `performance.now()`; post must intersect `viewportHeight/2`
  and be ≥50% visible for 3 continuous seconds; reset on scroll-away/hidden/background/navigation; no cross-session
  accumulation; batch events (no request per scroll). Reuse/extend `post_telemetry_events`/`post_views`.
- Server: authoritative qualification, dedupe (1 billable view/viewer/post/24h, configurable), fraud checks.
- Tables: `engagement_events`, `verification_jobs`, `verification_results`, `fraud_assessments`, `earnings`
  (PENDING → VERIFIED → SETTLEMENT_PENDING → AVAILABLE; REJECTED, HELD_FOR_REVIEW, REVERSED, REFUNDED, EXPIRED),
  `settlement_jobs`, `worker_failures` (dead-letter).
- Workers (extend `server/worker.js`; DB-backed queue with `FOR UPDATE SKIP LOCKED`, idempotent, retry/backoff):
  validate → dedupe → risk score (low/medium/high; high → HELD) → compute reward → ledger (`pending` → `verified`) →
  settlement after configurable period/refund window → `available`. Never ban on one weak signal.
- Like/unlike churn, self-engagement, duplicate reposts/comments must not generate rewards.

### Phase 4 — Creator Programme & Creator Fund
- Eligibility (all admin-configurable): age ≥18, ≥2,000 followers, ≥250,000 eligible *organic* views in rolling
  90 days, active Premium, identity verification (`kyc_submissions`), good standing, approved application.
  Paid/Boost/Ad impressions are excluded from organic counts. Personal and Creator accounts equal; no auto-verification.
- Tables: `creator_applications`, `creator_status`, `creator_eligibility_history`, `creator_fund_periods`,
  `creator_fund_allocations`, `reward_calculations`.
- Fund: allocation ≤ 20% of collected NET Premium revenue (exclude failed/unpaid/refunded; document fee accounting),
  Boo retains ≥ 80%, never distribute beyond fund balance, never create liabilities from uncollected revenue
  (enforced via non-negative `sys:creator_fund` ledger account + DB check).
- Dashboard: views, completion, retention, engagement, pending/verified/available/rejected, history, filters, charts.

### Phase 5 — Organization subscriptions
- Plans (kobo): Basic 400000/mo & 4,080,000/yr; Plus 600000 & 6,120,000; Enterprise 900000 & 9,180,000; Custom configurable.
  Annual = 12 × monthly × 0.85. Affiliate limits: Basic 0, Plus 5, Enterprise 20, Custom >20.
- Reuse `organization_affiliations`. Add `organization_plans`, `organization_subscriptions`, `organization_admins`,
  `organization_invitations`, `organization_audit_logs`; prevent unauthorized affiliation claims (invite + approve);
  org verification distinct from KYC and Premium.

### Phase 6 — Customization marketplace
- Tables: `marketplace_categories`, `marketplace_items`, `marketplace_assets`, `marketplace_purchases`,
  `user_entitlements` (free / premium-included / purchased; permanent or `expires_at`), `applied_customizations`.
- Rules: permanent purchases survive Premium expiry; premium-included require active Premium unless bought;
  limited editions and purchase limits enforced atomically; refunds via compensating ledger entries.
- UI: browse/search/filter/preview/purchase/apply/remove/inventory/history. Do not rewrite profile pages; add hooks only.

### Phase 7 — Boo Boost and Boo Ads (separate systems)
- Boost: promote an existing post (objective, budget, duration, pay, pause/resume/end, validated analytics). Add to
  existing post actions; do not rebuild composer/detail.
- Ads: separate campaign platform (objective, targeting, budget, daily cap, creatives, preview, approval, scheduling,
  analytics, spend/payment history). Price = Boost price × (1 + `ads_markup_percent`, default 5%).
- Rate card (configurable, kobo): view 50/75, like 300/500, repost 800/1200, comment 500/800 (standard/verified).
  Premium does not give verified pricing. Charge only selected, validated, de-duplicated events; auto-pause at budget.
- Label organic vs boosted vs sponsored in UI; paid reach never counts as organic creator performance.
- Funding separation: ad billing events must not automatically become creator earnings.

### Phase 8 — Legal agreements
- Tables: `agreements`, `agreement_versions` (title, version, effective/updated date, content, status, audience,
  requires_acceptance), `agreement_acceptances` (append-only; user, version, timestamp, context).
- Draft the documents listed in the spec (ToS, Privacy, Premium, Creator, Wallet, Withdrawal, Org, Ads, Boost,
  Marketplace, Refund, Fraud, Data retention …) by extending existing docs. Re-acceptance on material change.
- **All must be flagged for qualified Nigerian legal review** (incl. wallet/e-money/CBN implications) before publishing.

### Phase 9 — Admin Financial Control Centre (extend `admin/`)
- Premium/creator/org/marketplace/ads management, withdrawal queue, reconciliation (Paystack vs ledger),
  fraud alerts, verification/worker status, legal management, developer-app management.
- RBAC with permissions, mandatory reason on sensitive actions, immutable audit log; ordinary admins cannot bypass
  financial safeguards.

### Phase 10 — Developer Panel (extend `developer-portal/`)
- Document only endpoints that exist, classified public / private / admin / restricted-financial / webhook.
  Scopes, key rotation (secrets shown once), signed outbound webhooks with retries/event IDs/replay protection,
  delivery history, real usage metrics. Never expose wallet balances or Paystack secrets.

### Phase 11 — Security, performance, final report
- Pen-test style review (IDOR, replay, webhook forgery, privilege escalation), rate limits, log redaction,
  Postgres RLS verification, indexes/EXPLAIN on financial queries, bounded queries, worker recovery tests,
  migration tests on a staging copy. Produce the final implementation report (spec §25) with real test results.

## 4. Open questions / external dependencies

- Does the Paystack account have Plans/Subscriptions, Transfers, and refunds API enabled? (unconfirmed)
- Net-revenue accounting method for the Creator Fund (how Paystack fees/refunds are netted) — needs finance sign-off.
- Legal review of all agreements and wallet regulatory status — not done, must be done by counsel.
- Design research of X/YouTube/TikTok creator and ads dashboards was **not performed yet**; do per-interface in Phases 2–9.

## 5. Environment variables

| Var | Purpose |
|---|---|
| `DATABASE_URL` | Supabase Postgres (rotate password!) |
| `PAYSTACK_SECRET_KEY` | Required for payments/webhook/transfers (server only) |
| `PAYSTACK_PUBLIC_KEY`, `PAYSTACK_WEBHOOK_SECRET` | Reserved; not yet read by code |
| `CLIENT_URL` / `PUBLIC_ORIGIN` | Public web origin (`https://boosocial.app`) used in share links/callbacks |
| `ALLOW_SANDBOX_WALLET` | Must stay unset in production |

## 6. How to continue

```bash
cd server && npm ci && npm test      # expect 21 pass
```
Start each phase by: (1) add tables to `schema.sql` + `BOO_TABLES`, (2) service with ledger postings,
(3) routes, (4) tests, (5) Postgres hardening migration file, (6) UI, (7) docs. Keep commits small.
