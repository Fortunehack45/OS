<div align="center">

<br />

<img src="./client/public/boo-logo.svg" alt="Boo" width="120" />

<h1>Boo Engineering &amp; Developer Onboarding Guide</h1>

<p>Everything a new engineer needs to understand Boo's full stack, architecture, design decisions, and living feature history.</p>

</div>

---

> [!IMPORTANT]
> **Living Document Rule (`DEVELOPMENT_RULES.md` Rule 6)**
>
> Whenever a new feature, architectural change, or major fix is implemented in Boo, **this file MUST be updated** in the [Feature & Architecture Decision Log](#feature--architecture-decision-log) with:
> 1. **What** was implemented
> 2. **Why** we built it that way
> 3. **How** it works (files, routes, tables, and key design details)

---

## Table of Contents

1. [What Boo Is (The Big Picture)](#1-what-boo-is-the-big-picture)
2. [Monorepo Layout & How the 4 Apps Connect](#2-monorepo-layout--how-the-4-apps-connect)
3. [Full Tech Stack & Why We Chose It](#3-full-tech-stack--why-we-chose-it)
4. [Deep Dive: How Every Subsystem Works](#4-deep-dive-how-every-subsystem-works)
   - [4.1 Database Layer (Dual SQLite + Supabase PostgreSQL)](#41-database-layer-dual-sqlite--supabase-postgresql)
   - [4.2 Authentication, Sessions, Multi-Account & Android Keystore](#42-authentication-sessions-multi-account--android-keystore)
   - [4.3 Social Feed, Posts, Comments, Reposts & Quote Comments](#43-social-feed-posts-comments-reposts--quote-comments)
   - [4.4 Boo Developer Portal, AI Agents & OAuth 2.0](#44-boo-developer-portal-ai-agents--oauth-20)
   - [4.5 Real-World Safety, GPS Tracking & Emergency SOS](#45-real-world-safety-gps-tracking--emergency-sos)
   - [4.6 Creator Economy & Anti-Scam Escrow Wallet](#46-creator-economy--anti-scam-escrow-wallet)
   - [4.7 Admin Console & SDUI Control Plane](#47-admin-console--sdui-control-plane)
   - [4.8 Native Android (`ng.boo.app`) & CI/CD APK Builds](#48-native-android-ngbooapp--cicd-apk-builds)
   - [4.9 Boo Engine (Shared Rust WASM & Android Native Performance Engine)](#49-boo-engine-shared-rust-wasm--android-native-performance-engine)
   - [4.10 Security Architecture & AI Multimodal / Account-Intelligence Controls](#410-security-architecture--ai-multimodal--account-intelligence-controls)
5. [UI/UX & Engineering Rules](#5-uiux--engineering-rules)
6. [Local Development & Testing Workflow](#6-local-development--testing-workflow)
7. [Feature & Architecture Decision Log](#7-feature--architecture-decision-log)

---

## 1. What Boo Is (The Big Picture)

**Boo** is a mobile-first social media platform, creator economy, autonomous AI ecosystem, and real-world personal-safety app designed for web (PWA) and native Android (`ng.boo.app`).

Unlike a typical CRUD social app, Boo combines five tightly integrated pillars on a single backend:
1. **Social & Media**: Algorithmic feeds, Reels, threaded comments, reposts, quote posts & quote comments, polls, drafts, scheduled posts, Communities, Cashtags (`$TICKER`), rich OpenGraph link previews, an X-style 3-state in-app browser, encrypted DMs, and Group Chats.
2. **Developer & AI Ecosystem**: A standalone Developer Portal where developers connect AI agents (Gemini, Claude, DeepSeek, ChatGPT, Grok, Custom HTTP) to Boo accounts and integrate **Sign in with Boo (OAuth 2.0)**.
3. **Personal Safety**: Live meetup check-ins, expiring GPS tracking links (`/track/:shareToken`), anti-spoofing velocity checks, Hold-to-SOS, Silent Duress PIN, and Quick-Hide discreet weather cover.
4. **Escrow Creator Wallet**: Atomic NGN wallet and two-sided escrow system preventing scam transactions between creators and clients.
5. **Control Plane**: Standalone Admin Console with RBAC, feature flags, kill switches, Server-Driven UI (SDUI), and security event auditing.

---

## 2. Monorepo Layout & How the 4 Apps Connect

```text
OS/
├── boo-engine/         # Shared Rust Performance Core (Cargo workspace: WASM + Android JNI)
├── client/             # Main Boo Social + Safety PWA & Capacitor Android App (Port 5173)
├── server/             # Unified Express 5 REST API & Background Engines (Port 4000)
├── developer-portal/   # Standalone Boo Developer Portal SPA (Port 5174)
├── admin/              # Standalone Boo Admin Console SPA (Port 5174)
├── .github/workflows/  # CI/CD: android-apk.yml & boo-engine-ci.yml
├── vercel.json         # Production multi-service routing (/api/* -> server, /* -> client)
└── render.yaml         # Single-origin Node 22 deployment blueprint
```

### How requests flow in production:
- **Web (`client/`)** talks to `/api/*` on the same origin (rewritten by `vercel.json` or served directly by `server/index.js` on Render).
- **Android (`ng.boo.app`)** runs the built `client/dist` inside a Capacitor WebView and sends requests over HTTPS to the production API with `Authorization: Bearer <accessToken>` + native Android Keystore refresh tokens.
- **Developer Portal (`developer-portal/`)** and **Admin Console (`admin/`)** are independent Vite + React SPAs that authenticate against the same `server/` API (`/api/developer/*`, `/api/admin/*`).
- **Boo Engine (`boo-engine/`)** runs natively on Android via JNI (`BooEnginePlugin` + `libboo_engine_android.so`) and in web browsers via WebAssembly Workers (`wasm-pkg/boo_engine_web_bg.wasm`), with automatic JS/TS fallbacks across all 3 frontends.

---

## 3. Full Tech Stack & Why We Chose It

| Area | Choice | Why We Chose It |
|---|---|---|
| **Frontend** | React `19.3` + TypeScript `~7.0` + Vite `8.4` | Fast HMR, strict typing across complex post/comment/safety state, minimal bundle overhead. |
| **Performance Engine** | Rust `1.100.0` (`boo-engine/` + `wasm-bindgen 0.2.130` + `cargo-ndk 4.1.2`) | Additive cross-platform core compiled once to WebAssembly (off-main-thread Web Workers) and Android JNI `.so` (`arm64-v8a`, `armeabi-v7a`) for zero-copy media metadata scanning, pixel forensics, and CPU-bound tasks without replacing React, TypeScript, Java, or Capacitor. |
| **Styling** | Custom CSS tokens in `client/src/index.css` (**No Tailwind**) | Gives exact native Light/Dark theming, safe-area inset math (`--safe-top`, `--safe-bottom`), and Boo's clean tonal surface design without utility-class bloat. |
| **Mobile Shell** | Capacitor `9.0` + Custom Java Plugins | Lets us ship one React codebase as a PWA and a native Android app (`ng.boo.app`), while dropping down to Java (`BooEnginePlugin`, `BooSecureStorage`, `JobService`) where WebView/JS APIs are insecure or limited. |
| **Backend** | Node.js `22.x` + Express `5.3` + Zod `4.6` | Native async error handling in Express 5, strict request validation with Zod, and built-in `node:sqlite` + `node --test` with zero heavy ORM overhead. |
| **Database** | Dual Adapter: SQLite (dev/test) + Supabase PostgreSQL (`pg`, prod) | Developers can run the entire backend + test suite locally in 1 second with **zero database setup**, while production runs on Supabase PostgreSQL (`boo.*` schema) with 100% Row-Level Security (RLS). |

---

## 4. Deep Dive: How Every Subsystem Works

### 4.1 Database Layer (Dual SQLite + Supabase PostgreSQL)

- **Key files**: `server/db/adapter.js`, `server/db/database.js`, `server/db/schema.sql`
- **How it works**:
  - When `DATABASE_URL` is set, `database.js` connects to Supabase PostgreSQL (`pg` pooler with `search_path=boo,public`).
  - When `DATABASE_URL` is unset (local dev & CI tests), `adapter.js` uses Node 22's built-in `node:sqlite` in-memory/file database and translates `?` placeholders / dialect differences automatically.
  - Schema migrations are idempotent (`CREATE TABLE IF NOT EXISTS` + `ALTER TABLE` guards) in `database.js` so new columns roll out cleanly across both SQLite and Postgres.

### 4.2 Authentication, Sessions, Multi-Account & Android Keystore

- **Key files**: `server/utils/crypto.js`, `server/services/sessionService.js`, `server/middleware/auth.js`, `client/src/api.ts`, `client/android/app/src/main/java/ng/boo/app/BooSecureStorage.java`
- **How it works**:
  - **Access Tokens**: Short-lived (15-minute) JWTs kept **only in memory** (`client/src/api.ts`), never in `localStorage`.
  - **Refresh Tokens**: Opaque rotating tokens stored in `user_sessions`. On web, stored in `HttpOnly; Secure` cookies. On Android, stored in **Android Keystore AES-256 `EncryptedSharedPreferences`** via the custom `BooSecureStorage` Capacitor plugin.
  - **Reuse Detection**: If a rotated refresh token is replayed, the entire token family is revoked immediately.
  - **Multi-Account Switching**: Account switcher stores per-account session slots securely, deduplicates concurrent refresh calls, and self-heals corrupted Keystore prefs without forcing re-login prompts.

### 4.3 Social Feed, Posts, Comments, Reposts & Quote Comments

- **Key files**: `server/routes/social.js`, `server/services/algorithm.js`, `client/src/components/PostCard.tsx`, `PostDetailView.tsx`, `CommentThread.tsx`, `RepostSheet.tsx`, `QuotedPostEmbed.tsx`
- **How it works**:
  - **Engagement & Feeds**: `algorithm.js` ranks **For You** vs chronological **Following** feeds using recency, engagement velocity, media type, and affinity.
  - **Reposts & Quote Comments**: Not just top-level posts — **comments and replies can also be reposted and quoted**. When a comment is quoted (`quoted_comment_id`), `social.js` attaches `quoted_comment` metadata alongside `quoted_post`, and `PostDetailView.tsx` + `PostCard.tsx` render `<QuotedPostEmbed />` so users see the quoted comment inside expanded threads too.
  - **Media & Rich Text**: Supports multi-image grids, `XVideoPlayer.tsx` with scrubber, voice notes, polls (`PollCard.tsx`), custom emojis (`RichEmojiComposer.tsx`), Cashtags (`$TICKER`), and OpenGraph link previews (`linkPreview.js`) opening in `BooBrowserSheet.tsx`.

### 4.4 Boo Developer Portal, AI Agents & OAuth 2.0

- **Key files**: `developer-portal/src/App.tsx`, `server/routes/developer.js`, `server/services/aiAgentService.js`, `client/src/components/OAuthAuthorizeView.tsx`
- **How it works**:
  - **Native Boo UI**: `developer-portal/` was designed to match Boo's clean tonal mobile/desktop UI (zero AI-ish glows or cluttered borders, full Light/Dark parity).
  - **AI Account Connector**: Developers link an AI provider (**Gemini**, **Claude**, **DeepSeek**, **ChatGPT**, **Grok**, or **Custom HTTP**) to a Boo account with a custom system prompt, model, and API key.
  - **Triggering**: `processAiMentions()` triggers automatically when an AI account is `@mentioned` in a post/comment, replied to directly, or when a user **quotes an AI's post or comment**.
  - **Full Context + Live Web/News**: Before calling the AI provider, `aiAgentService.js` builds rich context including the target post, parent thread, full comment section, any quoted post/comment (and its own comments), plus real-time internet/news search results.
  - **Timeouts & Serverless**: Provider timeout is **3 minutes (180s)**, and Vercel serverless runs use `waitUntil` so replies complete reliably without blocking user requests.
  - **Silent Skip (`[NO_REPLY]`)**: If an AI decides a post/comment is not meaningful and returns empty text or any variant of `[NO_REPLY]` / `[NO REPLY]` / `NO_REPLY`, `aiAgentService.js` logs `status = 'skipped'` in `ai_invocation_logs` and **never posts a public comment or notification**.
  - **OAuth 2.0 ("Sign in with Boo")**: Third-party apps register client IDs/secrets in the Developer Portal and redirect users to `OAuthAuthorizeView.tsx` for scoped authorization code exchange.

### 4.5 Real-World Safety, GPS Tracking & Emergency SOS

- **Key files**: `server/app.js`, `server/services/escalation.js`, `client/src/components/HoldSosButton.tsx`, `DiscreetCover.tsx`, `LiveTrackView.tsx`
- **How it works**:
  - Users book/verify meetup check-ins and attach up to 5 trusted `+234` emergency contacts.
  - `/track/:shareToken` serves an auto-refreshing live safety page with GPS breadcrumbs and SOS status; it automatically returns `410 Gone` once checked out.
  - Haversine velocity checks flag physically impossible GPS jumps and block simulated coordinates in production.
  - **Hold-to-SOS** requires a 1.5s hold to prevent accidental triggers; **Silent Duress PIN** fakes a calm "Checked Out" UI while silently dispatching `SILENT_DURESS` via Termii SMS / WhatsApp Cloud API.

### 4.6 Creator Economy & Anti-Scam Escrow Wallet

- **Key files**: `server/routes/social.js` (wallet/escrow routes), `client/src/components/WalletPanel.tsx`
- **How it works**:
  - Two-sided escrow (`fund` → `deliver` → `release` / `dispute` / `refund`) prevents creators or clients from running off with funds.
  - Balances use conditional atomic SQL updates and `Idempotency-Key` deduplication (`wallet_idempotency_keys`) to eliminate double-spend race conditions.

### 4.7 Admin Console & SDUI Control Plane

- **Key files**: `admin/src/App.tsx`, `server/routes/admin.js`, `server/routes/control.js`, `server/services/controlPlane.js`, `client/src/components/SduiRenderer.tsx`
- **How it works**:
  - Protected by `ADMIN_EMAILS` RBAC. Manages feature flags, emergency kill switches, Server-Driven UI layouts, org/affiliate approvals (`affiliated_org`), KYC reviews, wallet adjustments, and redacted `security_events` audit logs.

### 4.8 Native Android (`ng.boo.app`) & CI/CD APK Builds

- **Key files**: `client/capacitor.config.ts`, `client/android/app/src/main/java/ng/boo/app/*`, `.github/workflows/android-apk.yml`
- **How it works**:
  - Builds `client/dist` (verifying zero `.map` sourcemaps), runs `npx cap sync android`, and compiles an R8-minified Release APK (`minifyEnabled true`, `shrinkResources true`).
  - Background notifications use `BooNotificationJobService` + `BootReceiver` + `NotificationActionReceiver`, reading encrypted credentials from Android Keystore.

### 4.9 Boo Engine (Shared Rust WASM & Android Native Performance Engine)

- **Key files**:
  - Rust workspace: [`boo-engine/`](./boo-engine/README.md) (`Cargo.toml`, `rust-toolchain.toml` pinned to `1.100.0`, `crates/boo-{core,media,feed,search,cache,data}`, `bindings/web`, `bindings/android`)
  - Web TypeScript facades & ES Workers: `client/src/engine/`, `admin/src/engine/`, `developer-portal/src/engine/`
  - Android JNI/Capacitor plugin: `BooEngineNative.java`, `BooEnginePlugin.java`, registered in `MainActivity.java`, ProGuard keep rules in `proguard-rules.pro`
- **Architecture & Fallback Design**:
  - **One shared Rust core** compiles once into `boo_engine_web_bg.wasm` (`wasm32-unknown-unknown`, `269.76 kB` raw / `103.60 kB` gzip) for browsers/PWAs and `libboo_engine_android.so` (`arm64-v8a` `579 KB` & `armeabi-v7a` `420 KB`, 16 KB ELF page-aligned) for Android via `cargo-ndk`.
  - **Runtime capability router (`BooPerformanceEngine`)**: On Android Capacitor, `nativeAvailable` routes heavy binary/pixel operations asynchronously through `BooEnginePlugin` (2-thread background executor -> JNI `BooEngineNative` -> Rust). On web browsers, an off-main-thread **ES Web Worker** initializes WASM lazily (`wasmWorkerClient`) using transferable `ArrayBuffer` slices. If WASM/Worker or native `.so` loading fails, pure TypeScript fallbacks handle every call with zero crashes.
  - **Panic & Auth Safety**: `boo-engine/Cargo.toml` uses `panic = "unwind"` so every Android JNI entrypoint wraps execution in `std::panic::catch_unwind` (never crashing ART). Access/refresh tokens, Android Keystore secrets, webhook secrets, and E2EE passphrases never enter Rust/WASM or persisted UI snapshot caches.
  - **Measured Benchmarks & Dispatch Thresholds** (`Node v22.23.5` + `rustc 1.100.0 --release`):
    - **Active in Rust/WASM & JNI:** `scanMediaMetadata` (`23.725 ms` JS -> `11.005 ms` WASM [**2.16x**] / `7.242 ms` Native [**3.28x**]) and `analyzePixelForensics` (`1.092 ms` JS -> `0.802 ms` WASM [**1.36x**] / `0.468 ms` Native [**2.33x**]), plus off-main-thread `analyzePortraitFace` (`0.513 ms` JS / `0.710 ms` WASM / `0.459 ms` Native). `readHeadTailBytes` in `mediaAuthenticity.ts` slices only head/tail bytes (`~270 KB`) instead of loading 75 MB videos into RAM.
    - **Retained JS fast-path below break-even:** JSON serialization across JS <-> WASM makes small/medium batches slower than V8 JIT (`rankFeed` `n=2000`: `0.561 ms` JS vs `3.485 ms` WASM JSON vs `0.107 ms` Native; `searchDocuments` `n=2000`: `0.271 ms` JS vs `3.902 ms` WASM JSON; `planCacheEviction` `n=200`: `0.020 ms` JS vs `0.226 ms` WASM JSON). Dispatch guards (`rankFeed < 5000`, `searchDocuments < 2500`, `planCacheEviction < 500`, `serializeCsv < 1500`) retain zero-lag JS execution for typical UI slices and offload massive corpora cleanly.

### 4.10 Security Architecture & AI Multimodal / Account-Intelligence Controls

- **Key files**: [`server/utils/urlSecurity.js`](./server/utils/urlSecurity.js), [`server/app.js`](./server/app.js), [`server/routes/admin.js`](./server/routes/admin.js), [`server/routes/control.js`](./server/routes/control.js), [`server/routes/developer.js`](./server/routes/developer.js), [`server/routes/social.js`](./server/routes/social.js), [`server/routes/community_group.js`](./server/routes/community_group.js), [`server/services/aiAgentService.js`](./server/services/aiAgentService.js), [`server/services/securityLogger.js`](./server/services/securityLogger.js), [`SECURITY_CHANGELOG.md`](./SECURITY_CHANGELOG.md)
- **Zero-Trust Security Stack**:
  - **SSRF & Open-Redirect Defense**: `validateOutboundUrl` and `validateSafeBrowserUrl` block cloud metadata hosts (`169.254.169.254`), loopback/private/CGNAT/NAT64 IPs, DNS rebinding pivots, and dangerous schemes (`javascript:`, `file:`, `data:`) with `redirect: 'error'` across developer apps (`websiteUrl`, `redirectUris`, `webhookUrl`), AI agent endpoints, bio website fetches, `/api/link-preview`, `/api/link-reader`, `/api/og/*`, and OAuth authorize redirects.
  - **OAuth 2.0 Hardening**: Atomic `used_at IS NULL` & `revoked_at IS NULL` updates, constant-time `timingSafeStringEqual` for PKCE & secrets, and `ALLOWED_OAUTH_SCOPES` subset checks.
  - **Media XSS, Paywalls & Deleted Media**: `SAFE_MEDIA_MIME_SET` rejects SVG everywhere; `/api/media/*` streams with `nosniff` + sandbox CSP, HMAC-signed `?exp=&sig=` capability tokens (`subscribers_only = 1`), and `404` when `is_deleted = 1`.
  - **Atomic Escrow & DM Crypto**: Escrow settlement runs conditional SQL transitions before crediting wallets; DMs encrypt plaintext at rest in `messages.body` with AES-256-GCM (`enc:v1:...`); admin DM decryption accepts header/POST passphrases only (`X-Boo-Audit-Passphrase`) and logs `ADMIN_DM_DECRYPT_AUDIT`.
  - **Admin / Control RBAC & SPA Hygiene**: Owner-only admin role modifications, immediate `revokeAllUserSessions` + OAuth token revocation on role change/delete, `Cache-Control: no-store`, `Object.create(null)` prototype-pollution guards, in-memory Admin/Developer tokens + `HttpOnly` refresh cookies + `sessionStorage`-only non-PII overview caches, strict Vercel CSP, Capacitor `allowNavigation` allowlist, and revoked `EXECUTE` on `public.rls_auto_enable()`.
- **Developer-Gated AI Multimodal & Account Dossiers (Default OFF)**:
  - Developers control `allow_post_media` (pictures + video inline/keyframe/poster inspection across Vision LLMs and webhooks), `allow_account_profiles` (public bio, badges, affiliations, stats, and recent public posts), `allow_bio_websites` (SSRF-safe bio & `profile_links` website snapshots), and `allow_account_mentions` (all public posts/comments `@mentioning`, tagging, or discussing an account) from **Developer Portal -> Context & Tools** (each defaults OFF/`0` and strictly excludes private/deleted/`subscribers_only` records).

---

## 5. UI/UX & Engineering Rules

All contributors MUST follow [`DEVELOPMENT_RULES.md`](./DEVELOPMENT_RULES.md):
1. **Safe-Area Insets**: Every fixed/sticky header and bottom bar must use `var(--safe-top)` / `var(--safe-bottom)` so nothing enters the Android/iOS status bar.
2. **No Tailwind**: Use Boo's CSS tokens in `client/src/index.css`. Respect `avatar_shape` (`circle` vs `square`).
3. **Affiliate Badges Everywhere**: Always render `<AffiliateBadge />` whenever `affiliated_org` is present.
4. **Clean Native Design**: No neon glows, no colored outer box-shadows, no decorative gradients, no excessive 1px borders — use tonal surface separation and support both Light & Dark modes.
5. **GitHub & APK Rule**: Never commit/push without explicit approval; whenever saving to GitHub, also trigger `gh workflow run android-apk.yml --ref main`.
6. **Living Documentation Rule**: Update this `DEVELOPER_GUIDE.md` whenever a new feature or architectural change is implemented.

---

## 6. Local Development & Testing Workflow

```bash
# Terminal 1: Backend API (http://localhost:4000, SQLite auto-enabled)
cd server && npm install && npm run dev

# Terminal 2: Main Client PWA (http://localhost:5173)
cd client && npm install && npm run dev

# Terminal 3 (optional): Developer Portal or Admin Console (http://localhost:5174)
cd developer-portal && npm install && npm run dev
```

Run automated tests before every commit:
```bash
# 1. Boo Engine (Rust unit/contract tests + Node WASM cross-platform parity)
npm run engine:test
npm run engine:bench

# 2. Rebuild WASM / Android native libraries (when modifying boo-engine/)
./boo-engine/scripts/build-wasm.sh
./boo-engine/scripts/build-android.sh

# 3. Server API & security regression tests
cd server
DISABLE_RATE_LIMITS=1 node --test test/api.test.js
NODE_ENV=production DISABLE_RATE_LIMITS=1 node --test test/security.test.js
```

---

## 7. Feature & Architecture Decision Log

> **How to update this section:** Every time we ship a new feature, major bugfix, or architectural change, add an entry at the top of this log including the **Commit Code** (hash), **What**, **Why**, and **How (Files & Details)**.

### 2026-12-11 — Stabilize AI Provider-Key Encryption (working tree)
- **What:** Added a dedicated `BOO_AI_ENCRYPTION_KEY`, previous-key support, and a descriptive decryption failure for AI provider credentials.
- **Why:** AES-GCM authentication failed when API-key records were encrypted under a different deployment's `BOO_TOKEN_SECRET`, preventing AI accounts from responding.
- **How:** `server/services/aiAgentService.js` now encrypts with the dedicated stable secret and tries the current/previous dedicated and legacy token secrets for decryption. Documented shared-instance and rotation requirements in `.env.example`, `README.md`, and this guide; covered key rotation and legacy decryption in `server/test/security.test.js`.

### 2026-12-11 — Scope Login Throttling Per Account (working tree)
- **What:** Added email-scoped login throttling while retaining a higher network-wide safety limit.
- **Why:** The former shared IP threshold could block unrelated users on the same network after one account generated many failed logins.
- **How:** `server/app.js` hashes the normalized login email for a 25-attempt, 15-minute account bucket and applies a separate 120-attempt IP bucket. `server/test/security.test.js` verifies that exceeding one account's limit does not block another account on the same IP.

### 2026-12-10 — Fix `setup-android@v3` Deprecated `tools` Package in Android APK CI (`0585621`)
- **Commit:** [`0585621`](https://github.com/Fortunehack45/OS/commit/0585621)
- **What:** Updated [`.github/workflows/android-apk.yml`](./.github/workflows/android-apk.yml) to pass `packages: platform-tools ndk;28.2.13676358` to `android-actions/setup-android@v3`.
- **Why:** `setup-android@v3`'s default `packages: tools platform-tools` failed in GitHub Actions with `Warning: Failed to find package 'tools'` because Google removed the legacy `tools` SDK package.
- **How:** Overrode `packages` explicitly in `android-apk.yml` so `sdkmanager` installs `platform-tools` and `ndk;28.2.13676358` directly.

### 2026-12-10 — End-to-End Platform Security Hardening, AI Multimodal Vision & Developer-Gated Account Dossiers (`a058619`)
- **Commit:** [`a058619`](https://github.com/Fortunehack45/OS/commit/a058619)
- **What:**
  1. Hardened every backend, frontend, mobile, deployment, and live Supabase layer against SSRF, open redirects, OAuth race/scope attacks, media SVG XSS & paywall bypass, escrow double-release races, DM plaintext leaks, prototype pollution, timing attacks, admin RBAC escalation, and SPA `localStorage` token/PII persistence (`SECURITY_CHANGELOG.md`).
  2. Expanded AI agents (`aiAgentService.js`, `developer.js`, `schema.sql`, `database.js`, live Supabase `boo.ai_agents`) with full access to public post pictures & videos (Gemini `inlineData` images/videos, Anthropic `image`, OpenAI-compatible `image_url` + automatic HTTP `400`/`422` text fallback, `ffmpeg`/poster fallback, and webhook `thread.media`) plus rich per-account intelligence dossiers (public bios, badges/affiliations, own public posts, SSRF-safe live bio/profile website snapshots, and everywhere accounts are `@mentioned`, tagged, or discussed).
  3. Added 4 independent Developer Panel `SettingRow` toggles defaulting **OFF (`0` / `false`)** — `allow_post_media`, `allow_account_profiles`, `allow_bio_websites`, `allow_account_mentions` — across `developer-portal/src/App.tsx`, `developer-portal/src/api.ts`, `developer.js`, `schema.sql`, `database.js`, and live Supabase Postgres.
  4. Documented all platform security invariants in `DEVELOPMENT_RULES.md` Section 7, `DEVELOPER_GUIDE.md` Section 4.10, and `SECURITY_CHANGELOG.md`.
- **Why:** Eliminates critical exploit vectors across OAuth, SSRF proxies, paywalled/deleted media, escrow wallets, admin operations, and SPA storage while letting developers grant AI agents deep visual and account intelligence cleanly on an explicit opt-in per-capability basis.
- **How:** Added `server/utils/urlSecurity.js`, hardened `server/app.js`, `server/routes/{admin,control,developer,social,community_group}.js`, `server/services/{aiAgentService,securityLogger}.js`, `admin/src/{api.ts,App.tsx}`, `developer-portal/src/{api.ts,App.tsx}`, `client/src/components/OAuthAuthorizeView.tsx`, `client/capacitor.config.ts`, `*vercel.json`, applied live Supabase migration `harden_rls_auto_enable_and_ai_agent_access_toggles` (`0 WARN / 0 ERROR`), and verified with adversarial security tests (`server/test/security.test.js` 12/12) and multimodal/dossier tests (`server/test/api.test.js` 12/12).

### 2026-12-10 — Integrate Boo Engine (Shared Rust WebAssembly + Native Android Performance Engine) & Fast-Load Admin / Developer Portals (`a058619`)
- **Commit:** [`a058619`](https://github.com/Fortunehack45/OS/commit/a058619)
- **What:**
  1. Built the shared **Boo Engine** Rust Cargo workspace (`boo-engine/`) compiling both WebAssembly (`wasm32-unknown-unknown`, `269.76 kB` raw / `103.60 kB` gzip) and native 16 KB page-aligned Android shared libraries (`arm64-v8a` `579 KB` & `armeabi-v7a` `420 KB`) via `wasm-bindgen 0.2.130` and `cargo-ndk 4.1.2`.
  2. Added off-main-thread **ES Web Workers** + runtime capability routers (`wasm -> JS fallback`) across `client/`, `admin/`, and `developer-portal/`, plus the native Java/JNI Capacitor plugin (`BooEnginePlugin`, `BooEngineNative`) in `client/android/app/src/main/java/ng/boo/app/`.
  3. Eliminated serial waterfalls and full-file memory allocations: switched `mediaAuthenticity.ts` to `Blob.slice()` head/tail reading (`readHeadTailBytes`), switched `admin/src/App.tsx` to progressive endpoint hydration + non-secret snapshot caching + WASM CSV export, and switched `developer-portal/src/App.tsx` to `Promise.all` parallel loading + non-secret snapshot caching (stripping `webhook_secret`) + optimistic toggle updates.
  4. Added cross-platform contract tests (`boo-engine/tests/cross_platform_test.mjs`), comparative JS vs WASM & Native Rust benchmarks (`engine_bench.mjs`, `native_bench.rs`), Vercel `.wasm` MIME/cache headers, service worker `.wasm` bypass, and CI workflows (`boo-engine-ci.yml` + `android-apk.yml`).
- **Why:** Media forensics (270 KB binary signature scanning & Laplacian pixel variance), portrait checks, and heavy admin exports ran on JavaScript's main thread without cross-platform native acceleration, while `admin/` (12-call blocking `Promise.all`) and `developer-portal/` (serial `/api/auth/me` -> `/api/developer/overview`) stalled first paint on every launch.
- **How:** Benchmarks showed `scanMediaMetadata` (`2.16x` WASM / `3.28x` Native) and `analyzePixelForensics` (`1.36x` WASM / `2.33x` Native) win decisively in Rust/WASM off the main thread, whereas JSON-bound collection tasks (`rankFeed`, `searchDocuments`, `planCacheEviction`, `serializeCsv`) are faster in V8 below break-even thresholds (`5000 / 2500 / 500 / 1500` items). Tuned capability guards to route heavy media/binary/large-batch tasks to Rust and keep small UI slices in instant JS. Updated `boo-engine/*`, `client/src/engine/*`, `admin/src/*`, `developer-portal/src/*`, `client/android/*`, `.github/workflows/*`, `vercel.json`, `README.md`, and `DEVELOPER_GUIDE.md`.

### 2026-12-09 — Disable Replies & Comments on Deleted Posts (`b6a7546`)
- **Commit:** [`b6a7546`](https://github.com/Fortunehack45/OS/commit/b6a7546)
- **What:** Updated `POST /api/posts/:id/comments` (`server/routes/social.js`) to reject new comments with HTTP `410` when `targetPost.is_deleted === 1`, and hid the docked reply composer in `PostDetailView.tsx` when `post.is_deleted` is true.
- **Why:** Once an author deletes a post, existing replies remain viewable under the deleted placeholder, but no one should be able to post new comments under it.
- **How:** Updated `server/routes/social.js` and `client/src/components/PostDetailView.tsx`.

### 2026-12-09 — API Playground One-Click Token & Client Secret Guardrail (`607e026`)
- **Commit:** [`607e026`](https://github.com/Fortunehack45/OS/commit/607e026)
- **What:** Added a one-click **Generate Token** button and inline `boo_sec_...` Client Secret warning in the Developer Portal API Playground (`developer-portal/src/App.tsx`), plus a descriptive `401` message in `requireOAuthScope()` (`server/routes/developer.js`) when a Client Secret is passed instead of a Bearer Access Token (`boo_at_...`).
- **Why:** Users testing the API Playground were pasting their newly created OAuth `client_secret` (`boo_sec_...`) instead of an access token (`boo_at_...`), receiving an opaque `401 Invalid or expired access token`.
- **How:** Updated `developer-portal/src/App.tsx` and `server/routes/developer.js`.

### 2026-12-09 — AI Explicit Unknown Location Disclosure (`fa82519`)
- **Commit:** [`fa82519`](https://github.com/Fortunehack45/OS/commit/fa82519)
- **What:** Updated `formatPromptMessages()` in `server/services/aiAgentService.js` so when `approxUserLocation` is unavailable (permission off or toggle disabled), the AI is explicitly instructed not to guess and to clearly state that it does not know the user's location.
- **Why:** Prevents AI agents from hallucinating or guessing a user's city when location data is unavailable.
- **How:** Added `else` prompt block in `formatPromptMessages()` (`server/services/aiAgentService.js`).

### 2026-12-09 — Coarse Device Geolocation Priority for Accurate AI Approximate Location (`46f1e07`)
- **Commit:** [`46f1e07`](https://github.com/Fortunehack45/OS/commit/46f1e07)
- **What:** Added coarse device coordinate caching (`lat.toFixed(2)`, `lng.toFixed(2)` — ~1 km city-level box, never exact coordinates) in `client/src/api.ts`, sent via `X-Boo-Approx-Lat` / `X-Boo-Approx-Lng` on post/comment creation, allowed in `server/app.js` CORS, and prioritized in `resolveApproxLocation()` (`server/services/aiAgentService.js`) using Nominatim/Photon reverse-geocoding (`zoom=10`) before falling back to IP/edge geolocation.
- **Why:** Mobile ISPs (e.g., MTN/Airtel/Glo in Nigeria) route IP traffic through regional gateways (such as Ibadan or Lagos), causing IP-only geolocation to misreport a user in Ilesa, Osun as being in Ibadan.
- **How:** Updated `client/src/api.ts`, `server/app.js`, and `server/services/aiAgentService.js`.

### 2026-12-09 — AI Approximate Request Location Toggle, Built-In Dropdowns, Solid Developer Navbar & Rule 0 (`a59caed`)
- **Commit:** [`a59caed`](https://github.com/Fortunehack45/OS/commit/a59caed)
- **What:**
  1. Added Rule 0 to `DEVELOPMENT_RULES.md` requiring reading `DEVELOPMENT_RULES.md` and `DEVELOPER_GUIDE.md` before doing anything.
  2. Added `allow_user_location` toggle to `ai_agents` (`schema.sql`, `database.js`, `developer.js`, live Supabase Postgres) and wired `extractRequestGeoHints` + `resolveApproxLocation` in `aiAgentService.js` and `social.js` so AI agents can personalize responses using the requester's real approximate City/Region/Country (from edge headers or public IP geolocation, never exact address/coordinates).
  3. Made `.dp-header` and `.dp-bottom-nav` in `developer-portal/src/index.css` 100% solid `var(--bg-canvas)` (fixing transparent navbars) and built a custom `BooSelect` dropdown component in `developer-portal/src/App.tsx` replacing all native `<select>` menus.
- **Why:** Developers needed a privacy-safe toggle for AI agents to know the requester's real approximate location, and the Developer Portal needed solid non-transparent navbars and native built-in dropdowns.
- **How:** Updated `DEVELOPMENT_RULES.md`, `server/db/schema.sql`, `server/db/database.js`, `server/routes/developer.js`, `server/routes/social.js`, `server/services/aiAgentService.js`, `developer-portal/src/api.ts`, `developer-portal/src/index.css`, `developer-portal/src/App.tsx`, and live Supabase Postgres (`boo.ai_agents.allow_user_location`).

### 2026-12-09 — Worldwide Location Search, X-Style Deleted Post Tombstones, Profile Visit Tracking & Real Unique Views (`a59caed`)
- **Commit:** [`a59caed`](https://github.com/Fortunehack45/OS/commit/a59caed)
- **What:**
  1. Upgraded `GET /api/locations/search` (`server/routes/social.js`) to query both Photon (`photon.komoot.io/api/?lang=en`) and OpenStreetMap Nominatim (`accept-language=en`) in parallel with prefix-first ranking and ASCII filtering when searching in English.
  2. Implemented X-style soft-delete tombstones (`posts.is_deleted`, `posts.deleted_at`) when a deleted post has replies or active quotes: deleted posts are hidden from feeds, search, bookmarks, and profile tabs, while replies/quotes still display `"This post was deleted by the post author."` in `PostDetailView.tsx`, `QuotedPostEmbed.tsx`, and `ProfilePanel.tsx`.
  3. Wired `profile_visit` analytics tracking (`POST /api/posts/:id/track-event`) in `PostCard.tsx` when tapping a post author's avatar, name, or `@handle` (alongside `detail_expand` in `PostDetailView.tsx`).
  4. Fixed inflated view counts caused by a missing `boo.post_views` table in live Supabase Postgres: created `boo.post_views`, reconciled `boo.posts.views_count` to unique `post_views` counts, and enforced atomic `INSERT INTO post_views ... ON CONFLICT (post_id, user_id) DO NOTHING` before incrementing `views_count`.
- **Why:** Nominatim alone returned off-target/non-English results (e.g., `"Delawar"` -> Arabic/Australian results); hard-deleting posts broke reply threads and quote embeds with 404s; `profile_visits` wasn't tracked from feed cards; and missing `boo.post_views` in Postgres caused `.catch(() => null)` to increment `views_count` on every request (>100 views with only 29 users).
- **How:** Updated `server/db/schema.sql`, `server/db/database.js`, `server/routes/social.js`, `client/src/api.ts`, `client/src/components/PostCard.tsx`, `client/src/components/PostDetailView.tsx`, `client/src/components/QuotedPostEmbed.tsx`, `client/src/components/ProfilePanel.tsx`, and live Supabase Postgres (`boo.post_views`, `boo.posts.is_deleted`, `boo.posts.deleted_at`).

### 2026-12-09 — Restrict Post Analytics to Post Author Only (`6bc31a8`)
- **Commit:** [`6bc31a8`](https://github.com/Fortunehack45/OS/commit/6bc31a8)
- **What:** Restricted `GET /api/posts/:id/analytics` (`server/routes/social.js`) to return `403` for non-authors, and made the `Views` button/count in `PostCard.tsx`, `PostDetailView.tsx`, and `CreatorStudioPanel.tsx` non-interactive on other users' posts.
- **Why:** Post Analytics (`Post activity`) should only be accessible to the post's author, matching X's privacy model.
- **How:** Added `row.author_id !== req.user.id` check in `social.js` and `isMyPost` / `author_id === currentUser.id` guards in `PostCard.tsx`, `PostDetailView.tsx`, and `CreatorStudioPanel.tsx`.

### 2026-12-09 — Fix Creator Studio Header Gap & Centering, Analytics Coming Soon & Post Analytics Fallback (`db6917d`)
- **Commit:** [`db6917d`](https://github.com/Fortunehack45/OS/commit/db6917d)
- **What:**
  - Hid the main `top-bar` when `tab === 'creator-studio'` (`client/src/App.tsx`), centered the header title across `CreatorStudioPanel.tsx` and all its sub-pages, and tightened top content padding (`10px`).
  - Marked **Creator Studio -> Analytics** as `Coming soon`.
  - Added a `/api/posts/:id` fallback in `PostAnalyticsModal.tsx` so Post Analytics loads immediately for both existing and new posts even if `/analytics` hasn't rolled out to the backend yet.
  - Added the sub-page header & spacing rule to `DEVELOPMENT_RULES.md`.
- **Why:** Eliminates the duplicate top-bar gap above `Creator Studio`, keeps Creator Studio's `Analytics` consistent with `Coming soon`, and prevents `"Could not load analytics for this post."` on existing posts.
- **How:** Updated `App.tsx`, `CreatorStudioPanel.tsx`, `PostAnalyticsModal.tsx`, and `DEVELOPMENT_RULES.md`.

### 2026-12-09 — Database-Driven `subscriptions_enabled`, Zero-Stale Profile Loading, Upgraded Skeletons & DB Indexes
- **Commit:** [`079aa00`](https://github.com/Fortunehack45/OS/commit/079aa00)
- **What:**
  - Added `subscriptions_enabled INTEGER NOT NULL DEFAULT 0` to `users` (`schema.sql`, `database.js`, live Supabase Postgres `boo.users`, and `social.js` profile payload) and gated profile `Subscribe` / `Subscribers` / `Subscribing` UI behind `Boolean(profile.subscriptions_enabled)` (off for everyone until enabled in DB).
  - Fixed stale profile flashing in `ProfilePanel.tsx` by clearing `data` synchronously on `profileIdentifier` change and guarding async responses with `profileSeqRef`.
  - Upgraded loading skeletons in both `ProfilePanel.tsx` (80px avatar, 2-line bio, 3 meta rows, `Following · Followers` stats, 5 underline tabs) and `PostAnalyticsModal.tsx` (layout-matched preview card, 3-column engagement bar, `Impressions`, and 2×2 metrics grid).
  - Added composite Postgres indexes on `boo.posts`, `boo.post_comments`, `boo.notifications`, `boo.follows`, and `boo.organization_affiliations` for faster feed, profile, and notification queries.
- **Why:** Prevents wrong/stale profile info from flashing before fresh DB data arrives, keeps subscription UI cleanly database-driven, and speeds up database queries across web and mobile.
- **How:** Updated `schema.sql`, `database.js`, `server/routes/social.js`, `client/src/api.ts`, `ProfilePanel.tsx`, and `PostAnalyticsModal.tsx`.

### 2026-12-09 — Creator Studio (Coming Soon), Post Analytics & Subscriptions Pause
- **Commit:** [`079aa00`](https://github.com/Fortunehack45/OS/commit/079aa00)
- **What:**
  - Removed the `YOUR COMMUNITIES` list from the side drawer (`client/src/App.tsx`) and added **Creator Studio** (`CreatorStudioPanel.tsx`, modeled on X's Creator Studio in Boo style) with **Programs** (`Original Content Rewards` & `Subscriptions` marked `Coming soon`), **Tools** (`Analytics`, `Inspiration`, `Creator Academy` marked `New`), and **Support**.
  - Added X-style **Post Analytics (`Post activity`)** (`PostAnalyticsModal.tsx` + `GET /api/posts/:id/analytics` + `POST /api/posts/:id/track-event` + `GET /api/creator/studio`) opened by tapping the Views (`📊`) icon on any post, with live tracking for `Impressions`, `Engagements`, `Detail expands`, `Profile visits`, `Likes`, `Reposts`, `Replies`, and `Bookmarks`.
  - Paused active Subscriptions across all pages (removed `Subscribe` buttons, `Subscribers`/`Subscribing` tabs, and `Subscribers only` compose pill; cleared active subscriptions in Supabase Postgres `boo.subscriptions`) until Creator Studio monetization criteria are finalized, and migrated `boo.posts` + `boo.ai_agents` in Supabase Postgres.
- **Why:** Centralizes monetization into Creator Studio while criteria are finalized, removes clutter from the navigation drawer, and gives creators real per-post analytics directly from the Views counter.
- **How:** Updated `schema.sql`, `database.js`, `server/routes/social.js`, `client/src/App.tsx`, `PostCard.tsx`, `PostDetailView.tsx`, `ProfilePanel.tsx`, `ProfileComposeModal.tsx`, and added `CreatorStudioPanel.tsx` & `PostAnalyticsModal.tsx`.

### 2026-12-09 — Verified-Only AI Toggle, Verified-Only Affiliations & Admin Premium Controls
- **Commit:** [`079aa00`](https://github.com/Fortunehack45/OS/commit/079aa00)
- **What:**
  - Linked **Premium = Verified** (`kyc_status === 'VERIFIED' || org_verified`) and added `POST /api/admin/users/:userId/premium` + **Make Premium / Revoke Premium** button in `admin/src/App.tsx`.
  - Added `only_verified_users` toggle to `ai_agents` (`schema.sql`, `database.js`, `developer.js`, `aiAgentService.js`, `developer-portal/src/App.tsx`) so developers can restrict an AI agent to respond only to verified (Premium) accounts.
  - Enforced that non-verified accounts cannot be affiliated (`social.js`, `admin.js`), **automatically withdrew** `organization_affiliations` whenever a user or organization loses verification/premium status (`admin.js`), and added verified-user joins on affiliation reads (`hydratePosts`, `getAffiliatedOrg`).
- **Why:** Ensures Premium perks align with verified accounts, lets AI owners prevent unverified spam triggers, and guarantees affiliate badges are immediately revoked if an account is no longer verified.
- **How:** Updated `server/routes/admin.js`, `server/routes/social.js`, `server/routes/developer.js`, `server/services/aiAgentService.js`, `server/services/scheduledPosts.js`, `developer-portal/src/App.tsx`, and `admin/src/App.tsx`.

### 2026-12-09 — Reset Scroll Position to Top When Opening Profiles
- **Commit:** [`079aa00`](https://github.com/Fortunehack45/OS/commit/079aa00)
- **What:** Added `window.scrollTo({ top: 0, left: 0, behavior: 'auto' })` (plus a `requestAnimationFrame` follow-up) inside `openProfile()` in `client/src/App.tsx` and on `[profileIdentifier]` change in `client/src/components/ProfilePanel.tsx`.
- **Why:** Navigating from a scrolled-down home feed, search, or notification list into a user profile preserved the previous `window.scrollY` offset, landing users in the middle/bottom of the profile instead of the banner/header.
- **How:** Reset `window` scroll coordinates synchronously and on the next animation frame whenever `openProfile()` is called or `ProfilePanel` mounts/changes `profileIdentifier`.

### 2026-12-09 — Fix Black Edges on Android Notification & Launcher Icon (`686eeb1`)
- **Commit:** [`686eeb1`](https://github.com/Fortunehack45/OS/commit/686eeb1)
- **What:** Composited all 5 densities (`mdpi`, `hdpi`, `xhdpi`, `xxhdpi`, `xxxhdpi`) of `client/android/app/src/main/res/mipmap-*/ic_launcher_foreground.png` onto full-bleed `#FFFFFF` canvases so the Boo icon is edge-to-edge white with no baked-in rounded rect or transparent outer margin.
- **Why:** Previously `ic_launcher_foreground.png` had a `267x267` white rounded square inside a `432x432` transparent canvas (`bbox 82..349`). When Android OEMs (e.g. HyperOS/MIUI) rendered the adaptive foreground in dark-mode notification shades, the transparent outer margin appeared as black edges around the white squircle.
- **How:** Alpha-composited each density's `ic_launcher_foreground.png` onto an opaque `#FFFFFF` canvas matching `ic_launcher_background.xml` (`#FFFFFF`), so the OS squircle mask clips cleanly into pure white like WhatsApp's borderless icon.

### 2026-12-09 — Developer Console Redesign & Granular AI Feature Toggles (`01338bb`)
- **Commit:** [`01338bb`](https://github.com/Fortunehack45/OS/commit/01338bb)
- **What:** Added granular per-agent feature toggles (`reply_in_collabs`, `reply_in_quotes`, `allow_web_search` alongside `is_active`, `reply_in_posts`, `reply_in_comments`, `allow_boo_context`) in `ai_agents` (`schema.sql`, `database.js`, `developer.js`, `aiAgentService.js`, `developer-portal/src/api.ts`) and redesigned `developer-portal/src/App.tsx` + `index.css` using Boo's native tonal surfaces (`--bg-subtle` / `--bg-canvas`), grouped iOS-style setting rows, segmented controls, and dark/light mode tokens.
- **Why:** Developers needed on/off switches for every AI behavior (especially replying to collab posts, quote posts/comments, and live web/news search) without an AI-ish, cluttered UI.
- **How:** Added `ensureAiAgentColumns()` in `server/routes/developer.js` for idempotent SQLite/Postgres column migration, enforced all 7 flags in `processAiMentions()` (`server/services/aiAgentService.js`), and rebuilt the Developer Console cards & bottom-sheet modals in `developer-portal/src/App.tsx`.

### 2026-12-08 — Fix `followingSet` Initialization Order & Portal Collab Sheet to `document.body` (`312bf49`)
- **Commit:** [`312bf49`](https://github.com/Fortunehack45/OS/commit/312bf49)
- **What:** Moved `const followingSet = new Set(...)` in `hydratePosts()` (`server/routes/social.js`) above the `extraCollabOnlyIds` block so collaborator follow status never hits a Temporal Dead Zone `ReferenceError`, and wrapped `CollabParticipantsSheet` in `createPortal(..., document.body)` (`client/src/components/CollabParticipantsSheet.tsx`) so tapping a collab avatar on the main feed opens the slide-up sheet above all feed/navigation layers.
- **Why:** Accessing `followingSet` before its `const` declaration crashed single-post and profile endpoints whenever a collab post had an external collaborator, and rendering `CollabParticipantsSheet` inline inside `PostCard` trapped its `position: fixed` layer inside the feed card's stacking context behind the bottom navigation bar.
- **How:** Reordered `followingSet` declaration in `server/routes/social.js` and added `createPortal(sheet, document.body)` in `client/src/components/CollabParticipantsSheet.tsx`.

### 2026-12-08 — AI Auto-Response on Collab & Scheduled Posts (`cdfe197`)
- **Commit:** [`cdfe197`](https://github.com/Fortunehack45/OS/commit/cdfe197)
- **What:** Extended `processAiMentions()` in `server/services/aiAgentService.js` to include active AI agents that are collaborators on `COLLAB` posts (`collab_user_id` / `collab_user_ids_json`), and wired `publishDraftRow()` in `server/services/scheduledPosts.js` to trigger `processAiMentions()` when a collab or scheduled post goes live.
- **Why:** Previously AI auto-replies only triggered on direct `POST /api/posts` and `POST /api/posts/:id/comments` requests with `@mentions` or quotes, so collab posts (published via invite acceptance or schedule) and comments on AI collab posts did not trigger the AI.
- **How:** Updated `buildThreadContext()` and `processAiMentions()` in `server/services/aiAgentService.js` and `publishDraftRow()` in `server/services/scheduledPosts.js`. Existing `[NO REPLY]` filtering still keeps the AI silent on non-meaningful triggers.

### 2026-12-08 — Collab 2-Avatar Overlap (All Shape Pairs) & Slide-Up Collaborators Sheet (`ed07ee8`)
- **Commit:** [`ed07ee8`](https://github.com/Fortunehack45/OS/commit/ed07ee8)
- **What:** Updated `CollabAvatarStack.tsx` to render only the first two overlapping avatars across all 4 frame pairs (`square/circle`, `square/square`, `circle/square`, `circle/circle`), added `CollabParticipantsSheet.tsx` slide-up sheet on avatar tap (using Boo's `.modal-backdrop` / `.modal-sheet` / `.dd-sheet-handle` with dark & light mode tokens, showing each participant's frame shape, verification badge, affiliate badge, and Follow/Following toggle), formatted the collab strip as `@author and @collab` (2 people) or `@author and N others` (3+ people), and hydrated collaborator `affiliated_org` & `is_following` in `server/routes/social.js`.
- **Why:** Users wanted clean 2-avatar overlapping stacks without `+N` clutter, a native slide-up list matching Boo's other bottom sheets in both light and dark modes, and concise `@author and @collab` / `@author and N others` attribution.
- **How:** Updated `CollabAvatarStack.tsx`, created `CollabParticipantsSheet.tsx`, wired both into `PostCard.tsx` and `PostDetailView.tsx`, and extended `hydratePosts()` in `social.js`.

### 2026-12-08 — Fix Square/Circle Collab Avatar Shapes & Overlap Spacing (`7e6fb2a`)
- **Commit:** [`7e6fb2a`](https://github.com/Fortunehack45/OS/commit/7e6fb2a)
- **What:** Fixed `hydratePosts()` in `server/routes/social.js` so org accounts with `avatar_shape = 'auto'` resolve to `'square'` instead of being forced to `'circle'`, and refined `CollabAvatarStack.tsx` overlap proportions (`42px` / `64%` sub-avatars, `2.5px` parallel `26%` cutout ring) so `square/square`, `square/circle`, `circle/square`, and `circle/circle` all overlap cleanly.
- **Why:** Forcing `'circle'` when `avatar_shape === 'auto'` overrode `getRegisteredAvatarShape()` and `org_verified`, causing square organization avatars to render as circles in collab stacks.
- **How:** Added `resolveShape(u)` in `social.js` (`org_verified || is_organization -> 'square'`) and `resolveParticipantShape()` + `org_verified` fallback in `CollabAvatarStack.tsx` and `PostCard.tsx`.

### 2026-12-08 — Register `collab_invites` in `adapter.js` `BOO_TABLES` (`18b0cb3`)
- **Commit:** [`18b0cb3`](https://github.com/Fortunehack45/OS/commit/18b0cb3)
- **What:** Added `'collab_invites'` to `BOO_TABLES` in `server/db/adapter.js`.
- **Why:** `qualifyBooSchema(sql)` only prefixes tables listed in `BOO_TABLES` with `boo.` for Supabase PgBouncer transaction pooling. Because `'collab_invites'` was missing from `BOO_TABLES`, Postgres threw `relation "collab_invites" does not exist` on `GET /api/notifications` and collab endpoints.
- **How:** Added `'collab_invites'` to `BOO_TABLES` in `server/db/adapter.js` so all `FROM`/`JOIN`/`INTO`/`UPDATE` queries automatically qualify it as `boo.collab_invites`.

### 2026-12-08 — Decouple `collab_invites` Enrichment from `/api/notifications` (`c7e257e`)
- **Commit:** [`c7e257e`](https://github.com/Fortunehack45/OS/commit/c7e257e)
- **What:** Replaced the `LEFT JOIN collab_invites` / `post_drafts` inside the main `GET /api/notifications` query in `server/routes/social.js` with a separate `.catch(() => [])` enrichment pass after fetching `notifications`.
- **Why:** Ensures core notifications always load reliably even if enrichment tables/columns are missing or mid-migration.
- **How:** Fetch base `notifications` + `users` rows first, then enrich `type === 'COLLAB'` rows via separate parallel queries with `.catch(() => [])`.

### 2026-12-08 — Apply Multi-Collab Supabase Postgres Migration & Fix `/api/notifications` JOIN (`1c02f00`)
- **Commit:** [`1c02f00`](https://github.com/Fortunehack45/OS/commit/1c02f00)
- **What:** Applied `add_multi_collab_invites` migration to Supabase Postgres (`boo.collab_invites` with RLS, `boo.posts.collab_user_ids_json`, `boo.post_drafts.collab_user_ids_json`, `boo.post_drafts.collab_hold_notified`) and fixed `GET /api/notifications` in `server/routes/social.js` to join `collab_invites` / `post_drafts` on `n.type = 'COLLAB'`.
- **Why:** Production runs on Supabase PostgreSQL (bypassing SQLite-only `database.js` `PRAGMA` migrations), so `GET /api/notifications` and collab endpoints failed until the Postgres table/columns existed and the `COLLAB` join matched.
- **How:** Applied Supabase migration via MCP and updated lines 3614–3615 of `server/routes/social.js`.

### 2026-12-08 — Connection Paused Resilience/Buttons & Multi-Collaborator Approval Flow (`e1363ae`)
- **Commit:** [`e1363ae`](https://github.com/Fortunehack45/OS/commit/e1363ae)
- **What:**
  1. Fixed the `"Connection Paused"` screen (`App.tsx`) to use Boo's `.btn btn-primary` / `.btn btn-secondary` pill buttons, added auto-recovery on `online` / `visibilitychange`, and added 3-attempt retry-with-backoff (`18s` timeout) on `/api/auth/refresh` in `client/src/api.ts`.
  2. Implemented **Multi-Collaborator Posts (up to 5 invitees + 1 author = 6 total)** with an approval gate (`collab_invites`, `PENDING_COLLAB` in `post_drafts`), inline **Accept / Decline** actions in `NotificationsPanel.tsx`, scheduled-post hold notifications (`COLLAB_HOLD`) when scheduled time arrives before all collaborators accept, and `<CollabAvatarStack />` diagonally overlapping avatars supporting `circle` and `square` avatar shapes in all combinations.
- **Why:**
  1. Single 12s refresh requests failed on transient mobile/cold-start hiccups and buttons lacked the `.btn` base class, making them render as raw rectangular HTML buttons.
  2. Collaboration posts needed consent from every collaborator before publishing (including holding scheduled posts if someone hasn't accepted) plus Instagram-style stacked avatars respecting Boo's `circle`/`square` shapes.
- **How:** Added `collab_invites` table & `collab_user_ids_json` columns (`schema.sql`, `database.js`), gated `POST /api/posts`, `POST /api/drafts`, and `scheduledPosts.js`, added `/api/collab-invites/:draftId(/respond)` in `social.js`, and wired `<CollabAvatarStack />`, `ProfileComposeModal.tsx`, `PostCard.tsx`, `PostDetailView.tsx`, and `NotificationsPanel.tsx`.

### 2026-12-08 — Frosted Blur Glass Profile Banner Action Buttons (`e6b88fc`)
- **Commit:** [`e6b88fc`](https://github.com/Fortunehack45/OS/commit/e6b88fc)
- **What:** Updated `#btn-profile-back` and `#btn-profile-more` in `ProfilePanel.tsx` from solid `#12161C` to translucent frosted blur glass (`rgba(15, 20, 25, 0.42)` + `backdropFilter: blur(12px)`).
- **Why:** Solid dark circles looked heavy over colorful/light banners; frosted blur glass blends naturally with the banner underneath.
- **How:** Applied `backdropFilter` / `WebkitBackdropFilter` with translucent dark tint and subtle `rgba(255, 255, 255, 0.16)` hairline ring on both floating header buttons.

### 2026-12-08 — Fix Horizontal Banner Cropping on Main Profile (`aspect-ratio: 3 / 1`) (`995baea`)
- **Commit:** [`995baea`](https://github.com/Fortunehack45/OS/commit/995baea)
- **What:** Changed `.profile-banner` in `client/src/index.css` from `height: calc(min(100vw, 580px) / 3 + var(--safe-top, 0px))` to `aspect-ratio: 3 / 1; width: 100%;`.
- **Why:** Adding `+ var(--safe-top, 0px)` made `.profile-banner` taller than `3:1` on mobile (`~2.38:1`), causing `background-size: cover` to zoom in and crop the left and right edges (hiding corner text/watermarks that were visible in Edit Profile).
- **How:** Using pure `aspect-ratio: 3 / 1` matches `Edit Profile` and `ImageEditorModal` (`1500 × 500`) 1:1 with zero horizontal cropping.

### 2026-12-08 — Match X (Twitter) 3:1 (`1500 × 500`) Profile Banner Dimensions (`5767cfe`)
- **Commit:** [`5767cfe`](https://github.com/Fortunehack45/OS/commit/5767cfe)
- **What:** Updated `.profile-banner` in `client/src/index.css` to `height: calc(min(100vw, 580px) / 3 + var(--safe-top, 0px))`, updated the Edit Profile banner preview in `ProfilePanel.tsx` to `aspectRatio: '3 / 1'`, and updated `ImageEditorModal.tsx` banner crop frame to `330 × 110` and export size to `1500 × 500` px.
- **Why:** Boo's previous fixed `124px` banner height (`~4.68:1` on desktop) and `150px` Edit Profile preview didn't match X's standard `3:1` banner (`1500 × 500`). Matching `3:1` keeps banners proportional across Edit Profile, Profile, mobile, and desktop while preserving `--safe-top` insets.
- **How:** Adjusted `.profile-banner` CSS, `ProfilePanel.tsx` Edit Profile banner preview (`aspectRatio: '3 / 1'`), and `ImageEditorModal` crop/export dimensions (`ProfilePanel.tsx` already reads `bannerWrapRef.current.offsetHeight` dynamically for sticky collapse).

### 2026-12-08 — Preserve Cashtag Compact (Rectangle) vs Chart (Square) Mode in Expanded Posts (`58edc68`)
- **Commit:** [`58edc68`](https://github.com/Fortunehack45/OS/commit/58edc68)
- **What:** Updated `PostDetailView.tsx` to pass `compact={mc?.mode !== 'chart'}` and `cardSurface={mc?.mode === 'chart'}` to `<CashtagInlineCard />`.
- **Why:** Expanded post views were forcing the large square chart card even when the author posted the cashtag in its rectangular compact form (`mode !== 'chart'`).
- **How:** Matched the `link_preview.mode` check already used in `PostCard.tsx` so expanded posts display the exact same compact rectangle or square chart selected by the author.

### 2026-12-08 — Fix `$BTC` / Crypto Cashtag ETF Collisions & Add Groq AI Provider Support (`c8edff2` / `9018b2a`)
- **Commits:** [`c8edff2`](https://github.com/Fortunehack45/OS/commit/c8edff2), [`9018b2a`](https://github.com/Fortunehack45/OS/commit/9018b2a)
- **What:**
  1. Fixed `/api/markets/quote/:symbol` and `/api/markets/search` in `server/routes/markets.js` so native cryptocurrencies (`$BTC`, `$ETH`, `$SOL`, etc.) resolve to the real cryptocurrency instead of US ETF/trust ticker collisions (e.g., Grayscale Bitcoin Mini Trust `BTC` at `$20.98`).
  2. Added **Groq** (`provider: 'groq'`, `https://api.groq.com/openai/v1/chat/completions`, default `openai/gpt-oss-120b`, `max_tokens: 1024`, also supporting `qwen/qwen3.8-27b` and `openai/gpt-oss-20b`) across `server/services/aiAgentService.js`, `server/routes/developer.js`, `developer-portal/src/api.ts`, and `developer-portal/src/App.tsx`, with automatic fallback for legacy `llama-3.3-70b-versatile`.
- **Why:**
  1. CoinGecko's unauthenticated search/markets endpoints frequently rate-limit (`429`), causing `/api/markets/quote/BTC` to fall back to Yahoo Finance `BTC` (Grayscale Bitcoin Mini Trust ETF) instead of `BTC-USD`.
  2. Developers wanted native Groq Cloud support alongside OpenAI, Gemini, Claude, DeepSeek, and xAI Grok; Groq deprecated `llama-3.3-70b-versatile` in favor of `openai/gpt-oss-120b` / `qwen/qwen3.8-27b`.
- **How:** Added parallel Yahoo Finance `${symbol}-USD` (`CRYPTOCURRENCY`) probing, `normalizeYahooCrypto()` normalization, crypto-over-ETF priority sorting in `markets.js`, and wired `'groq'` into backend Zod schemas, `aiAgentService.js`, and Developer Portal UI.

### 2026-12-08 — Borderless Monochrome Android Notification Icon (`ic_stat_boo.xml`) (`c8edff2`)
- **Commit:** [`c8edff2`](https://github.com/Fortunehack45/OS/commit/c8edff2)
- **What:** Created transparent-background monochrome vector drawable `client/android/app/src/main/res/drawable/ic_stat_boo.xml` and updated `BooNotificationJobService.java`, `MainActivity.java`, and `BooNotificationActionReceiver.java` to use `R.drawable.ic_stat_boo` with `#13B882` accent tint instead of `getApplicationInfo().icon`.
- **Why:** Passing the adaptive `@mipmap/ic_launcher` icon to `NotificationCompat.Builder.setSmallIcon()` caused Android/HyperOS notification cards to wrap the white launcher square inside a dark/black bordered frame. Using a proper transparent monochrome notification vector makes the notification icon clean and borderless.
- **How:** Scaled the Boo SVG glyph into a `24dp x 24dp` `#FFFFFF` vector (`ic_stat_boo.xml`) and replaced all three `setSmallIcon(...)` calls.

### 2026-12-08 — Strict AI `[NO_REPLY]` / `[NO REPLY]` Silent Skip Filtering (`021a624`)
- **Commit:** [`021a624`](https://github.com/Fortunehack45/OS/commit/021a624)
- **What:** Hardened `processAiMentions()` in `server/services/aiAgentService.js` so AI responses returning empty text, `[NO_REPLY]`, `[NO REPLY]`, `[NO-REPLY]`, `NO_REPLY`, or containing `[NO_REPLY]`/`[NO REPLY]` are silently logged as `status = 'skipped'` instead of posting a comment.
- **Why:** Different LLM providers sometimes output `[NO REPLY]` with a space instead of an underscore. Previously only `[NO_REPLY]` was filtered, causing raw skip tokens to leak publicly onto user posts.
- **How:** Regex check `/^\[?\s*NO[\s_-]*REPLY\s*\]?\.?$/i` and `/\[NO[\s_-]*REPLY\]/i` before inserting any reply comment or notification.

### 2026-12-08 — Quote Comments in Expanded Threads & AI Trigger on Quoted AI Posts/Comments (`1a09822`)
- **Commit:** [`1a09822`](https://github.com/Fortunehack45/OS/commit/1a09822)
- **What:** Fixed `PostDetailView.tsx` to render `quoted_comment` embeds cleanly when expanding a post, and updated `aiAgentService.js` to trigger connected AI agents when someone quotes an AI's post or comment.
- **Why:** Users could quote comments, but expanded post views hid the quoted comment context, and AI agents weren't notified when users quoted their posts/comments.
- **How:** Attached `quoted_comment` hydration in `social.js` & `PostDetailView.tsx`; added quoted-AI author detection in `processAiMentions()`.

### 2026-12-08 — Developer Portal Native Redesign, Repost/Quote Comments, 3-Min AI Timeout & Live Web Search (`5c05877`)
- **Commit:** [`5c05877`](https://github.com/Fortunehack45/OS/commit/5c05877) *(building on [`fb53163`](https://github.com/Fortunehack45/OS/commit/fb53163) & [`8babdbd`](https://github.com/Fortunehack45/OS/commit/8babdbd))*
- **What:** Redesigned `developer-portal/` into a clean Boo-native mobile/desktop UI; added repost & quote support for comments/replies; raised AI provider timeout to 3 minutes (with Vercel `waitUntil`); fed full comment-section + quoted-post context and live web/news search into AI prompts.
- **Why:** The initial Developer Portal felt generic/cluttered, users wanted X-style quoting of individual comments, and 55s timeouts + missing thread/web context caused AI replies to time out or hallucinate current events.
- **How:** Updated `developer-portal/src/*`, `server/services/aiAgentService.js`, `server/routes/social.js`, `client/src/components/RepostSheet.tsx`, and `client/src/components/PostDetailView.tsx`.

### 2026-12-08 — Boo Developer Portal, Multi-Provider AI Connector & OAuth 2.0 ("Sign in with Boo") (`b212424`)
- **Commit:** [`b212424`](https://github.com/Fortunehack45/OS/commit/b212424)
- **What:** Launched `developer-portal/`, `server/routes/developer.js`, `server/services/aiAgentService.js`, and `client/src/components/OAuthAuthorizeView.tsx`, plus premium custom emoji controls.
- **Why:** Enables external developers and creators to build autonomous AI accounts (Gemini, Claude, DeepSeek, ChatGPT, Grok, Custom AI) and integrate "Sign in with Boo" OAuth 2.0 into third-party apps.
- **How:** Added `ai_agents`, `ai_invocation_logs`, `oauth_clients`, `oauth_codes`, and `developer_api_keys` tables in `server/db/database.js` with auto-refreshing portal auth.

### 2026-12-08 — Android Keystore Persistence & Zero-Prompt Multi-Account Switching (`d779625` / `2dcb21b`)
- **Commits:** [`d779625`](https://github.com/Fortunehack45/OS/commit/d779625), [`1b70954`](https://github.com/Fortunehack45/OS/commit/1b70954), [`3e38c03`](https://github.com/Fortunehack45/OS/commit/3e38c03), [`2dcb21b`](https://github.com/Fortunehack45/OS/commit/2dcb21b)
- **What:** Fixed Capacitor plugin `.then()` Proxy hangs on startup, added self-healing `BooSecureStorage` Keystore recovery, and deduplicated concurrent token refreshes across account switches.
- **Why:** Switching accounts on Android previously caused random re-login prompts or startup hangs due to Capacitor Promise/Proxy behavior and race conditions on refresh token rotation.
- **How:** Updated `client/src/api.ts` and `client/android/app/src/main/java/ng/boo/app/BooSecureStorage.java`.

---

## Security Remediation, Performance Engine & Rust FYP Integration (2026-12-10)

### 1. Mandatory Production Environment Variables
In production (`NODE_ENV=production` or Vercel production), the API server fails fast at startup if any of the following are missing, under 32 characters, or set to placeholder values:
- `BOO_TOKEN_SECRET`: 32+ char high-entropy secret for JWT & refresh-token HMAC signing.
- `BOO_KYC_PEPPER`: 32+ char secret for privacy-minimized KYC document hashing.
- `BOO_DM_KEY`: 32+ char primary secret for AES-256-GCM DM encryption (`enc:v2:<kid>:...`).
- `BOO_DM_KEY_PREVIOUS` / `BOO_DM_KEYS` *(optional, rotation)*: Previous DM key(s) retained for zero-downtime decryption of historical `enc:v1:` and rotated `enc:v2:` messages.
- `ADMIN_EMAILS` *(optional)*: Explicit env-only allowlist (hardcoded email fallbacks in source code were permanently removed; admin privileges require DB `role = 'admin'`).

For AI provider keys, set `BOO_AI_ENCRYPTION_KEY` to a stable 32+ char secret shared by every API and worker instance; this keeps credential encryption independent from JWT signing. During rotation, retain the previous value in `BOO_AI_ENCRYPTION_KEY_PREVIOUS`. `BOO_TOKEN_SECRET` and `AEGIS_TOKEN_SECRET` remain supported for legacy records; if either has changed, provide its old value as `BOO_TOKEN_SECRET_PREVIOUS` or `AEGIS_TOKEN_SECRET_PREVIOUS`.

Keep the AI encryption key identical across the API and background worker. Existing encrypted provider keys are still tried against the legacy token secret; if that secret was replaced before setting a dedicated AI key, restore the former secret as a previous key or re-enter the provider key in the Developer Portal.

### 2. Optional Scale Infrastructure Env Vars
- `REDIS_URL` / `VALKEY_URL`: Enables distributed cache (`server/services/cacheService.js`) and atomic distributed rate limiting (`server/middleware/rateLimit.js`) across horizontal workers; falls back automatically to bounded in-memory LRU/TTL when unset.
- `R2_ACCOUNT_ID` / `R2_ENDPOINT`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_PUBLIC_URL`: Enables direct-to-object-storage AWS SigV4 presigned uploads via `POST /api/media/presign`; falls back gracefully to inline upload when unset.
- `ENABLE_EMBEDDED_WORKER=false`: Set on `boo-api` in `render.yaml` when running `node server/worker.js` as a dedicated Render background worker.
- `BOO_RUST_FYP_ENABLED=true` *(default `true`)*: Controls the in-process Rust FYP ranking engine (`boo-engine/bindings/fyp-node` -> `server/native/fyp-wasm/boo_fyp_node.js`). Disabling falls back transparently to identical JavaScript ranking in `server/services/algorithm.js`.

### 3. Android Release Signing (CI Only)
- Committed debug keystores (`boo-debug.keystore`) and hardcoded keystore passwords were removed.
- Production `assembleRelease` builds require GitHub Actions secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` and fail immediately if any secret is missing.

### 4. Database Compatibility
- New FYP tables (`post_telemetry_events`, `user_interest_profiles`, `post_performance_stats`, `user_feed_feedback`, `user_muted_creators`) and covering feed/engagement indexes are appended idempotently via `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` in `server/db/schema.sql` and registered in `BOO_TABLES` in `server/db/adapter.js`.
- `db.transaction()` in `server/db/adapter.js` provides atomic SQLite (mutex-serialized `BEGIN IMMEDIATE`) and PostgreSQL (`BEGIN`/`COMMIT`/`ROLLBACK`) transactions for refresh-token rotation and all wallet/subscription/escrow mutations.

---

## Universal Dynamic Social Link Preview System & Platform Performance Optimization (2026-12-10)

### 1. Universal Dynamic Social Link Previews (`server/services/ogPreviewService.js`)
Every shareable entity on Boo serves server-rendered Open Graph (`og:*`) and Twitter/X (`twitter:*`) metadata in the initial HTML response, backed by deterministic `?v=` cache-busting query strings, weak `ETag` + `304 Not Modified` conditional responses, and zero-dependency raster PNG fallbacks (`encodeRgbaPng`):
- **Posts (`GET /p/:postId`, `GET /api/og/post/:postId/image`, `GET /api/og/post/:postId/video`):**
  - Enforces a **strict first-media rule** (`media_items[0]`): image-first posts serve that exact image; video-first posts serve the video's cover/extracted frame composited with a centered translucent dark circular play button + white triangle (never falling back to a 2nd image); text-only posts serve the author's avatar or a Boo-branded raster PNG monogram.
  - Subscriber-only posts (`subscribers_only = 1`) never expose private media or content and serve a safe locked raster PNG. Deleted posts (`is_deleted = 1`) return HTTP `404`.
  - Video thumbnail extraction runs through a bounded asynchronous background queue (`enqueueVideoPosterJob`, max 2 concurrent `ffmpeg` processes, max 50 queued jobs) triggered on `POST /api/posts` so social crawlers never trigger synchronous `ffmpeg` storms.
- **Communities (`GET /c/:slugOrId`, `GET /api/communities/:id/avatar`):** Serves the community's own `avatar_url` (never the creator's avatar) or a raster PNG monogram; respects `is_disabled` (`404`) and hides descriptions for `restricted`/`private` communities.
- **Group Chats (`GET /g/:inviteCode`, `GET /api/groups/:id/avatar`):** Serves the group's own `avatar_url` (never a member's avatar) or a raster PNG monogram; enforces `invite_enabled` and `is_disabled` (`410`/`404`).
- **User Profiles (`GET /u/:username`, `GET /api/og/profile/:username/image`):** Serves `users.avatar_url` or a raster PNG monogram and strictly strips private fields (`precise_location`, `email`, `phone`, `dob`).
- **Routing & Invalidation:** `vercel.json` proxies `/p/:id`, `/c/:id`, `/g/:id`, `/u/:username`, `/api/og/(.*)`, `/api/communities/:id/avatar`, and `/api/groups/:id/avatar` to Railway; `CommunityDetailView.tsx` and `GroupInfoModal.tsx` use `getPublicOrigin()` for canonical share URLs; `PATCH`/`DELETE` mutations invalidate entity preview caches via `invalidatePostPreviewCache`, `invalidateProfilePreviewCache`, `invalidateCommunityPreviewCache`, and `invalidateGroupPreviewCache`.

### 2. Performance Optimizations & Benchmarks
- **Database Composite Indexes (`server/db/schema.sql`, `server/db/database.js`, and live Supabase `boo.*`):** Added `idx_posts_active_created`, `idx_posts_community_active`, `idx_posts_quoted_post`, `idx_posts_original_post`, `idx_follows_target_follower`, `idx_notifications_user_unread`, and `idx_messages_recipient_unread` (`EXPLAIN ANALYZE` on `boo.posts` feed query: `0.360 ms` execution time).
- **Cache Stampede Prevention (`server/services/cacheService.js`):** Added `cacheService.getOrSet(key, ttlSec, loaderFn)` with in-flight promise coalescing; applied to `/api/feed` candidate retrieval (`server/routes/social.js`).
- **Frontend Request Deduplication & Code Splitting (`client/`):**
  - `client/src/api.ts`: Coalesces concurrent identical un-signaled `GET` requests via `inflightGets`.
  - `HomeFeed.tsx`, `ProfilePanel.tsx`, `ReelsView.tsx`: Converted `CommunitiesDiscoverModal` and `ProfileComposeModal` to `React.lazy` + `<Suspense fallback={null}>`, eliminating `[INEFFECTIVE_DYNAMIC_IMPORT]` Vite warnings and cutting the main entry chunk (`dist/assets/index-*.js`) from **361.71 kB** (`86.60 kB` gzip) to **254.43 kB** (`60.80 kB` gzip) (**-29.7%**).
- **Rust/WASM Engine Benchmarks (`npm run engine:bench`):** `scanMediaMetadata (270KB)` WASM `11.136ms` vs JS `23.766ms` (`2.13x WASM faster`); `analyzePixelForensics (192x192)` WASM `0.767ms` vs JS `1.085ms` (`1.42x WASM faster`); `rankFeed (n=50/500/2000)` JS `0.010ms / 0.198ms / 0.559ms` (kept in JS for small/medium feeds to avoid WASM JSON serialization overhead).



## Paystack payments

Set on the server (Railway): `PAYSTACK_SECRET_KEY` (Paystack → Settings → API keys & webhooks).
In the Paystack dashboard set the **Live webhook URL** to `https://<your-api-host>/api/paystack/webhook`
(this URL must hit the backend, not the Vercel frontend). Events used: `charge.success`,
`transfer.success`, `transfer.failed`, `transfer.reversed`.
Deposits go through Paystack checkout (`POST /api/paystack/initialize`); subscriptions are paid from
the wallet balance; withdrawals use Paystack Transfers (requires Transfers enabled and a funded balance;
IP whitelisting must include the server's outbound IP if enabled).
