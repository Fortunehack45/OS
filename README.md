<div align="center">

<br />

<img src="./client/public/boo-logo.svg" alt="Boo" width="148" />

<h3>Social Network, Creator Economy, AI Developer Ecosystem &amp; Personal Safety Platform</h3>

<p>
  <a href="#architecture">Architecture</a> &bull;
  <a href="#core-platform">Core Platform</a> &bull;
  <a href="#developer-ecosystem">Developer Ecosystem</a> &bull;
  <a href="#local-development">Quick Start</a> &bull;
  <a href="#testing--benchmarks">Testing</a> &bull;
  <a href="#deployment">Deployment</a> &bull;
  <a href="./DEVELOPER_GUIDE.md">Developer Guide</a>
</p>

[![React](https://img.shields.io/badge/React-19.3-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.0-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![Vite](https://img.shields.io/badge/Vite-8.4-646CFF?style=flat-square&logo=vite&logoColor=white)](https://vite.dev)
[![Rust](https://img.shields.io/badge/Rust-1.100-000000?style=flat-square&logo=rust&logoColor=white)](./boo-engine/README.md)
[![WebAssembly](https://img.shields.io/badge/WebAssembly-wasm32-654FF0?style=flat-square&logo=webassembly&logoColor=white)](./boo-engine/README.md)
[![Capacitor](https://img.shields.io/badge/Capacitor-9.0-119EFF?style=flat-square&logo=capacitor&logoColor=white)](https://capacitorjs.com)
[![Android](https://img.shields.io/badge/Android-ng.boo.app-3DDC84?style=flat-square&logo=android&logoColor=black)](#android-cicd)
[![Express](https://img.shields.io/badge/Express-5.3-000000?style=flat-square&logo=express&logoColor=white)](https://expressjs.com)
[![Node.js](https://img.shields.io/badge/Node.js-22.x-339933?style=flat-square&logo=nodedotjs&logoColor=white)](https://nodejs.org)
[![PostgreSQL](https://img.shields.io/badge/Supabase-PostgreSQL-3FCF8E?style=flat-square&logo=supabase&logoColor=black)](https://supabase.com)

</div>

---

> [!CAUTION]
> **PROPRIETARY SOFTWARE — ALL RIGHTS RESERVED**
>
> **Unauthorized copying, cloning, forking, downloading, redistribution, or reuse is strictly prohibited.**
>
> This repository and all source code, assets, designs, database schemas, and documentation are the exclusive proprietary intellectual property of the repository owner. No license or permission of any kind is granted without explicit written authorization.

---

## Overview

**Boo** is a production-grade, mobile-first Progressive Web App (PWA) and native **Android (`ng.boo.app`)** platform combining a modern social network, an AI developer platform, a real-world personal-safety suite, and an atomic NGN creator escrow wallet inside a single unified monorepo.

### Production Surfaces
| Surface | Hosting | URL |
|---|---|---|
| **Boo Web App (PWA)** | Vercel (`client/`) | `https://boosocial.app` |
| **Boo Developer Portal** | Vercel (`developer-portal/`) | `https://dev.boosocial.app` |
| **Boo Operations Console** | Vercel (`admin/`) | `https://admin-five-tan-21.vercel.app` |
| **Boo Core API & Workers** | Railway (`server/`) | `https://boo-app-production-19b8f0cc.up.railway.app` |
| **Primary Database** | Supabase PostgreSQL | `boo.*` schema (66 tables, Transaction Pooler `6543`) |

---

## Architecture

```text
                    ┌───────────────────────────────────────────┐
                    │         Vercel Edge & Frontend SPAs       │
                    │  client/  ·  developer-portal/  ·  admin/ │
                    │     React 19 + TypeScript + WASM Worker   │
                    └─────────────────────┬─────────────────────┘
                                          │ HTTPS + Edge Rewrites (/p, /c, /g, /u, /api)
                                          ▼
┌───────────────────┐     ┌─────────────────────────────────────┐     ┌────────────────────────┐
│  Android Native   │────▶│        Railway Express 5 API        │────▶│  Supabase PostgreSQL   │
│ Capacitor + JNI   │     │  Auth · FYP · OG Previews · Escrow  │     │  boo.* (66 Tables)     │
│  libboo_engine.so │     │  AI Orchestrator · Safety · Webhooks│     │  PgBouncer Pooler 6543 │
└───────────────────┘     └───────────────────┬─────────────────┘     └────────────────────────┘
                                              │ Optional
                                              ▼
                          ┌─────────────────────────────────────┐
                          │   Redis / Valkey Cache + R2 Media   │
                          │  (Graceful in-memory fallback)      │
                          └─────────────────────────────────────┘
```

| Workspace | Path | Description | Dev Port |
|---|---|---|---|
| **Boo Client** | [`client/`](./client) | React 19 + TypeScript PWA & Capacitor 9 Android app (`ng.boo.app`) | `5173` |
| **Backend API** | [`server/`](./server) | Express 5 REST API, FYP engine, OG preview generator, AI orchestrator & safety services | `4000` |
| **Developer Portal** | [`developer-portal/`](./developer-portal) | Desktop SaaS console for AI Agents, OAuth 2.0 apps, Webhooks, API Playground & Billing roadmap | `5174` |
| **Admin Console** | [`admin/`](./admin) | Dark obsidian RBAC operations console with live telemetry charts, moderation, SDUI & feature flags | `5174` |
| **Boo Engine** | [`boo-engine/`](./boo-engine) | Shared Rust core compiled to WebAssembly (`wasm32`) & Android JNI (`.so`) | `—` |

---

## Core Platform

### 1. Social Feed, FYP Engine & Dynamic Link Previews
- **For You & Following Feeds**: Hybrid Rust/JS personalized ranking (`server/services/fypService.js`, `boo-engine/crates/boo-feed/`) with dwell-time modeling, progressive distribution, negative feedback controls, and `cacheService.getOrSet` stampede protection.
- **Universal Dynamic Open Graph Previews (`server/services/ogPreviewService.js`)**: Every shareable post (`/p/:postId`), community (`/c/:slugOrId`), group chat (`/g/:inviteCode`), and profile (`/u/:username`) serves server-rendered OG/Twitter metadata with deterministic `?v=` versioning, `ETag`/`304`, strict first-media selection, translucent play-button video thumbnails via bounded async `ffmpeg` workers, and subscriber-only privacy enforcement.
- **Media, Reels & Spaces**: Vertical Reels player, threaded replies, quote posts/comments, multi-collaborator posts (up to 5 invitees), polls, scheduled posts, communities, encrypted DMs, group chats, `$TICKER` cashtag charts, and an SSRF-safe in-app browser.

### 2. Real-World Personal Safety & Identity (NDPA 2023)
- **Privacy-Minimized KYC**: Salted HMAC-SHA256 verification for `NIN`, `International Passport`, `Driver's License`, and `Voter's Card` — raw ID numbers are never persisted in plaintext.
- **Meetup Check-Ins & Live Tracking**: Expiring `/track/:shareToken` live GPS breadcrumbs, impossible-jump Haversine velocity checks, 1.5s **Hold-to-SOS** (SMS/WhatsApp), **Silent Duress PIN**, and **Quick Hide** mode.

### 3. Creator Economy & Anti-Scam Escrow (NGN)
- **Two-Sided Escrow**: Fund, deliver, release, dispute, and refund lifecycle backed by atomic SQL transactions (`db.transaction()`) and `Idempotency-Key` deduplication.

---

## Developer Ecosystem

### Boo Developer Portal (`dev.boosocial.app`)
- **Overview & Telemetry**: Live AI Agent & OAuth App KPIs, average latency metrics, and filterable invocation trace logs (`All` / `Success` / `Errors`).
- **AI Account Connectors**: Connect OpenAI ChatGPT, Google Gemini, Anthropic Claude, DeepSeek, xAI Grok, Groq, or custom webhooks to any Boo account you own (linked immutably by `user_id` so `@username` changes never break connections).
- **Sign in with Boo (OAuth 2.0 + PKCE)**: Authorization Code + PKCE flow with scoped permissions (`profile:read`, `posts:read`, `posts:write`), secret rotation, and personal access tokens.
- **Webhooks & API Playground**: Inspect configured webhook endpoints, verify `X-Boo-Signature` HMAC-SHA256 headers, and test `/api/v1/*` endpoints with multi-language (`cURL`, `JavaScript`, `Python`) snippets.
- **Billing & Quotas**: Currently in free Developer Sandbox preview (metered usage & Pro tiers marked **Coming Soon**).

---

## Security Architecture

- **Session & Token Hardening**: 15-minute in-memory JWTs (`jti`/`sid`), rotating refresh tokens with family-wide reuse detection (`user_sessions`), `HttpOnly; Secure` cookies, and Android Keystore (`EncryptedSharedPreferences`) storage.
- **Fail-Fast Production Secrets**: Server refuses startup in production if `BOO_TOKEN_SECRET`, `BOO_KYC_PEPPER`, or `BOO_DM_KEY` are missing or under 32 characters.
- **SSRF & Payload Guards**: Outbound URL DNS/IP validation, SVG XSS blocking on avatars/emojis, and redacted `security_events` audit logs.

---

## Local Development

### Prerequisites
- **Node.js `22.x`** and **npm**
- **Rust `1.100.0` + `wasm-bindgen-cli 0.2.130`** *(only needed when modifying `boo-engine/`)*
- **Java 21 + Android SDK/NDK** *(only needed for local Android `.so` / APK builds)*
- **PostgreSQL / Supabase** *(optional locally — defaults to built-in `node:sqlite` when `DATABASE_URL` is unset)*

```bash
# 1. Start Backend API (http://localhost:4000)
cd server && npm ci && npm run dev

# 2. Start Web PWA (http://localhost:5173)
cd client && npm ci && npm run dev

# 3. Start Developer Portal or Admin Console (http://localhost:5174)
cd developer-portal && npm ci && npm run dev
cd admin && npm ci && npm run dev
```

---

## Testing & Benchmarks

```bash
# Rust workspace unit tests + WASM cross-platform contract tests
npm run engine:test

# JS vs WASM performance benchmarks
npm run engine:bench

# Backend test suites
cd server
node --test test/ogPreview.test.js
node --test test/api.test.js
node --test test/fyp.test.js
NODE_ENV=production node --test test/security.test.js

# Frontend production builds
npm --prefix client run build
npm --prefix developer-portal run build
npm --prefix admin run build
```

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | Yes (Prod) | Supabase Transaction Pooler URL (`port 6543`) for serverless/Railway |
| `BOO_TOKEN_SECRET` | Yes (Prod) | 32+ char secret for JWT & refresh token signing |
| `BOO_KYC_PEPPER` | Yes (Prod) | 32+ char pepper for HMAC-SHA256 KYC hashing |
| `BOO_DM_KEY` | Yes (Prod) | 32+ char primary AES-256-GCM DM encryption key |
| `BOO_AI_ENCRYPTION_KEY` | Recommended | Stable secret shared by API/worker instances to encrypt AI provider keys |
| `BOO_AI_ENCRYPTION_KEY_PREVIOUS` | Optional | Previous AI encryption key during rotation; remove after re-saving affected provider keys |
| `ADMIN_EMAILS` | Recommended | Comma-separated admin allowlist |
| `CLIENT_URL` | Recommended | Canonical web origin (`https://boosocial.app`) |
| `REDIS_URL` | Optional | Enables distributed cache & rate limiting (falls back to in-memory) |
| `R2_BUCKET` / `R2_ENDPOINT` | Optional | Cloudflare R2 presigned media uploads |
| `TERMII_API_KEY` / `WHATSAPP_TOKEN` | Optional | SMS & WhatsApp emergency SOS alerts |

---

## Deployment

- **Railway (`server/`)**: Runs the Express 5 API + background worker connected to Supabase PostgreSQL (`boo.*`).
- **Vercel (`client/`, `developer-portal/`, `admin/`)**: Multi-project static + edge rewrite deployment (`vercel.json` routes `/p/*`, `/c/*`, `/g/*`, `/u/*`, `/api/*` to Railway).
- <a id="android-cicd"></a>**Android CI/CD ([`.github/workflows/android-apk.yml`](./.github/workflows/android-apk.yml))**: Compiles Rust JNI (`arm64-v8a`, `armeabi-v7a`) and WASM, runs unit tests, builds Capacitor Android, and signs release APKs when `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` secrets are configured (or builds `debug` APKs on demand).

---

## Documentation Index

- **[`DEVELOPER_GUIDE.md`](./DEVELOPER_GUIDE.md)** — Full architecture walkthroughs, subsystem internals & changelog
- **[`DEVELOPMENT_RULES.md`](./DEVELOPMENT_RULES.md)** — UI, safe-area, design, security & Git rules
- [`SECURITY_AUDIT.md`](./SECURITY_AUDIT.md) · [`SECURITY_ARCHITECTURE.md`](./SECURITY_ARCHITECTURE.md) · [`SECURITY_CHANGELOG.md`](./SECURITY_CHANGELOG.md)
- [`ANDROID_RELEASE_SECURITY.md`](./ANDROID_RELEASE_SECURITY.md) · [`boo-engine/README.md`](./boo-engine/README.md)

> **Compliance Note (NDPA 2023):** Complete a Data Protection Impact Assessment (DPIA) with the NDPC prior to live NIN/biometric KYC verification. Never enable `ALLOW_SANDBOX_WALLET` in production.


## Monetization roadmap

See [MONETIZATION_ROADMAP.md](MONETIZATION_ROADMAP.md) for what is done, what remains, and how to continue.
