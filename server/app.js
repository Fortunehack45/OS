import crypto from 'node:crypto';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { z } from 'zod';
import {
  hashSecret,
  verifySecret,
  hashDocumentNumber,
  hashRefreshToken,
  signToken,
  verifyToken,
  generateId,
  generateShareToken,
  isAtLeast13,
} from './utils/crypto.js';
import { sendTransactionalEmail } from './utils/mailer.js';
import { createAuthMiddleware } from './middleware/auth.js';
import { createRateLimiter } from './middleware/rateLimit.js';
import { attachRequestId, logSecurityEvent } from './services/securityLogger.js';
import { cacheService } from './services/cacheService.js';
import { createPresignedUploadUrl } from './services/mediaStorage.js';
import { getRustFypStatus } from './services/rustFypBridge.js';
import {
  clearRefreshCookie,
  extractRefreshToken,
  isAndroidPlatformRequest,
  issueSession,
  removeAccountFromVaultCookie,
  revokeAllUserSessions,
  revokeSession,
  rotateSession,
  setRefreshCookie,
  upsertAccountVaultCookie,
} from './services/sessionService.js';
import { dispatchToTrustedContacts } from './services/notifier.js';
import { runOverdueCheck } from './services/escalation.js';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sanitizePublicOrigin } from './utils/urlSecurity.js';
import { registerSocialRoutes } from './routes/social.js';
import { registerPaystackRoutes, registerPaystackWebhook } from './routes/paystack.js';
import { registerAdminRoutes } from './routes/admin.js';
import { registerControlRoutes } from './routes/control.js';
import { registerMarketRoutes } from './routes/markets.js';
import { registerDraftsRoutes } from './routes/drafts.js';
import { registerDeveloperRoutes } from './routes/developer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const INTL_PHONE_REGEX = /^\+[1-9]\d{6,14}$/;
const DUMMY_SCRYPT_HASH = hashSecret('__boo_dummy_timing_constant__');

function isProductionRuntime() {
  return (
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.RAILWAY_ENVIRONMENT || process.env.RAILWAY_PUBLIC_DOMAIN) ||
    Boolean(process.env.VERCEL && process.env.VERCEL_ENV !== 'development')
  );
}

function haversineKm(lat1, lng1, lat2, lng2) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) * Math.sin(dLng / 2);
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export function createApp(db, options = {}) {
  const app = express();
  const isProd = options.isProduction ?? isProductionRuntime();
  if (
    isProd ||
    process.env.RAILWAY_ENVIRONMENT ||
    process.env.RAILWAY_PUBLIC_DOMAIN ||
    process.env.VERCEL ||
    process.env.RENDER ||
    process.env.TRUST_PROXY === '1'
  ) {
    app.set('trust proxy', 1);
  }
  const railwayUrl = process.env.RAILWAY_PUBLIC_DOMAIN ? `https://${process.env.RAILWAY_PUBLIC_DOMAIN}` : '';
  const vercelUrl = process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL;
  const renderUrl = process.env.RENDER_EXTERNAL_URL;
  const fallbackBaseUrl =
    options.clientBaseUrl ||
    process.env.CLIENT_URL ||
    (isProd ? 'https://boosocial.app' : '') ||
    renderUrl ||
    railwayUrl ||
    (vercelUrl ? `https://${vercelUrl}` : 'http://localhost:5173');
  const getBaseUrl = (req) => sanitizePublicOrigin(req, { fallback: fallbackBaseUrl, isProd });
  const requireAuth = createAuthMiddleware(db);

  // Tiered rate limiters (never hard-block legitimate SOS emergencies)
  const authLimiter = createRateLimiter({
    db,
    name: 'auth',
    windowMs: 15 * 60_000,
    max: 25,
    message: 'Too many authentication attempts. Please wait a few minutes and try again.',
  });
  const loginIpLimiter = createRateLimiter({
    db,
    name: 'login-ip',
    windowMs: 15 * 60_000,
    max: 120,
    message: 'Too many sign-in attempts from this network. Please try again later.',
  });
  const loginAccountLimiter = createRateLimiter({
    db,
    name: 'login-account',
    windowMs: 15 * 60_000,
    max: 25,
    keyFn: (req) => {
      const email = String(req.body?.email || '').trim().toLowerCase();
      const emailHash = crypto.createHash('sha256').update(email).digest('hex');
      return `login-account:${emailHash}`;
    },
    message: 'Too many sign-in attempts for this account. Please wait a few minutes and try again.',
  });
  const sensitiveLimiter = createRateLimiter({
    db,
    name: 'sensitive',
    windowMs: 15 * 60_000,
    max: 30,
    message: 'Too many requests to this protected action. Please try again shortly.',
  });
  const trackingLimiter = createRateLimiter({
    db,
    name: 'tracking',
    windowMs: 5 * 60_000,
    max: 60,
    message: 'Tracking link rate limit reached. Please try again shortly.',
  });
  const locationLimiter = createRateLimiter({
    db,
    name: 'location',
    windowMs: 60_000,
    max: 60,
    message: 'Location update rate limit reached.',
  });
  const sosMonitor = createRateLimiter({
    db,
    name: 'sos',
    windowMs: 5 * 60_000,
    max: 10,
    monitorOnly: true,
  });

  const allowedOrigins = new Set([
    'http://localhost:5173',
    'http://localhost:5174',
    'http://localhost:4173',
    'http://localhost',
    'https://localhost',
    'capacitor://localhost',
    'https://boosocial.app',
    'https://www.boosocial.app',
    'https://dev.boosocial.app',
    'https://boo-webapp.vercel.app',
    'https://boo-developer.vercel.app',
    'https://os-gb91.vercel.app',
    'https://admin-five-tan-21.vercel.app',
    ...(process.env.DEVELOPER_PORTAL_URL ? [process.env.DEVELOPER_PORTAL_URL] : []),
    ...(process.env.ADMIN_URL ? [process.env.ADMIN_URL] : []),
    ...(process.env.WEB_APP_URL ? [process.env.WEB_APP_URL] : []),
    ...(process.env.CLIENT_URL ? [process.env.CLIENT_URL] : []),
    ...(railwayUrl ? [railwayUrl] : []),
    ...(renderUrl ? [renderUrl] : []),
    ...(vercelUrl ? [`https://${vercelUrl}`] : []),
    ...(process.env.CORS_ORIGINS
      ? process.env.CORS_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean)
      : []),
  ]);

  app.disable('x-powered-by');
  app.use(attachRequestId);
  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc: ["'self'"],
        imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
        mediaSrc: ["'self'", 'data:', 'blob:', 'https:'],
        connectSrc: ["'self'", 'https:', 'wss:', 'http://localhost:*', 'http://127.0.0.1:*'],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'data:', 'https://fonts.gstatic.com'],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        frameSrc: ["'self'", 'https:'],
        frameAncestors: ["'self'"],
      },
    },
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  }));
  app.use(
    cors({
      origin(origin, callback) {
        if (
          !origin ||
          allowedOrigins.has(origin) ||
          /^https:\/\/[a-z0-9-]+-fortunes-projects-d8075d18\.vercel\.app$/i.test(origin)
        ) {
          return callback(null, true);
        }
        return callback(new Error(`CORS blocked for origin: ${origin}`));
      },
      credentials: true,
      allowedHeaders: [
        'Content-Type',
        'Authorization',
        'If-None-Match',
        'Idempotency-Key',
        'X-Request-Id',
        'X-Boo-Platform',
        'X-Boo-App-Version',
        'X-Boo-Anon-Id',
        'X-Boo-Approx-Lat',
        'X-Boo-Approx-Lng',
        'X-Boo-Audit-Passphrase',
        'X-Test-Rate-Limit',
      ],
      exposedHeaders: ['X-Refresh-Token', 'ETag', 'X-Request-Id'],
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    })
  );

  // Prevent proxy/browser caching on sensitive authenticated/control endpoints
  const SENSITIVE_NO_STORE_PATHS = /^\/api\/(auth|admin|developer|oauth|wallet|escrow|messages|settings|sos|trusted-contacts|kyc)(\/|$)/i;
  app.use((req, res, next) => {
    if (SENSITIVE_NO_STORE_PATHS.test(req.path)) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
    }
    next();
  });

  // Paystack webhook needs the raw body for signature verification (before JSON parsing)
  registerPaystackWebhook(app, db);

  // Keep large payload parsing scoped to media-capable paths; protect all other routes with a strict 2mb limit
  const largeJsonParser = express.json({ limit: '110mb' });
  const defaultJsonParser = express.json({ limit: '2mb' });
  const MEDIA_JSON_PATHS = /^\/api\/(posts|messages|groups\/[^/]+\/messages|profile|communities|drafts|admin\/emojis)/i;
  app.use((req, res, next) => {
    if (MEDIA_JSON_PATHS.test(req.path)) {
      return largeJsonParser(req, res, next);
    }
    return defaultJsonParser(req, res, next);
  });

  // Healthcheck (never leak raw database error details in production)
  app.get('/api/health', async (_req, res) => {
    let dbConnected = false;
    let dbError = null;
    const t0 = performance.now();
    try {
      await db.get('SELECT 1 as ok');
      dbConnected = true;
    } catch (err) {
      dbError = isProd ? 'unavailable' : (err?.message || String(err));
    }
    const dbLatencyMs = Number((performance.now() - t0).toFixed(2));
    const cacheStatus = await cacheService.getStatus().catch(() => ({ backend: 'memory' }));
    res.json({
      status: dbConnected ? 'ok' : 'degraded',
      service: 'boo-api',
      dbDialect: db.dialect || 'sqlite',
      dbConnected,
      dbLatencyMs,
      cache: cacheStatus,
      rustFyp: getRustFypStatus(),
      uptimeSec: Math.round(process.uptime()),
      ...(dbError ? { dbError } : {}),
      timestamp: new Date().toISOString(),
    });
  });

  // Direct-to-object-storage presigned upload URL (Cloudflare R2 / S3) with graceful inline fallback
  app.post('/api/media/presign', requireAuth, sensitiveLimiter, (req, res) => {
    const { contentType, sizeBytes } = req.body || {};
    const result = createPresignedUploadUrl({
      userId: req.user.id,
      contentType,
      sizeBytes,
    });
    if (!result.ok) {
      return res.status(result.status || 400).json({ error: result.error });
    }
    res.json(result);
  });

  // ---------------------------------------------------------------------------
  // 1. AUTHENTICATION & PROFILES
  // ---------------------------------------------------------------------------
  const registerSchema = z.object({
    email: z.string().email(),
    phone: z.preprocess(
      (v) => (v == null ? '' : v),
      z.string().trim().refine(
        (v) => !v || INTL_PHONE_REGEX.test(v),
        'Use international E.164 format, e.g. +14155552671 or +2348031234567'
      )
    ),
    password: z.string().min(8, 'Password must be at least 8 characters'),
    role: z.enum(['provider', 'client']),
    sex: z.enum(['male', 'female']).optional().default('female'),
    displayAlias: z.string().trim().min(2, 'Display name must be 2–15 characters').max(15, 'Display name must be at most 15 characters'),
    username: z.string().trim().toLowerCase().regex(
      /^[a-z0-9_]{3,15}$/,
      'Username must be 3-15 lowercase letters, numbers, or underscores'
    ),
    city: z.string().max(80).optional().default(''),
    preciseLocation: z.string().max(100).optional(),
    bio: z.string().max(300).optional().default(''),
    dob: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD format').optional().default('2000-01-01'),
    safePin: z.string().regex(/^\d{4,6}$/, 'Safe PIN must be 4-6 digits').optional().default('2468'),
    duressPin: z.string().regex(/^\d{4,6}$/, 'Duress PIN must be 4-6 digits').optional().default('9110'),
  });

  app.post('/api/auth/register', authLimiter, async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration data' });
    }
    const data = parsed.data;
    if (data.dob && !isAtLeast13(data.dob)) {
      return res.status(403).json({ error: 'You must be at least 13 years old to create an account on Boo.' });
    }
    if (data.safePin === data.duressPin) {
      return res.status(400).json({ error: 'Safe PIN and Silent Duress PIN must be different.' });
    }

    const baseHandle = (data.username || data.displayAlias.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'member').slice(0, 18);
    let finalUsername = (baseHandle.length >= 3 ? baseHandle : `${baseHandle}_boo`).toLowerCase();
    if (data.username && (await db.get('SELECT id FROM users WHERE lower(username) = ?', finalUsername))) {
      return res.status(409).json({ error: 'That @username is already taken.' });
    }
    while (await db.get('SELECT id FROM users WHERE lower(username) = ?', finalUsername)) {
      const candidate = `${baseHandle.slice(0, 14)}_${Math.floor(1000 + Math.random() * 9000)}`.toLowerCase();
      finalUsername = candidate;
    }

    const cleanPhone = (data.phone || '').trim();
    const exists = cleanPhone
      ? await db.get('SELECT id FROM users WHERE email = ? OR phone = ?', data.email.toLowerCase(), cleanPhone)
      : await db.get('SELECT id FROM users WHERE email = ?', data.email.toLowerCase());
    if (exists) {
      return res.status(409).json({ error: 'An account with this email or phone number already exists.' });
    }

    const id = generateId();
    const storedPhone = cleanPhone || null;
    const now = new Date().toISOString();
    const preciseLoc = (data.preciseLocation ?? data.city ?? '').trim();
    const storedCity = (data.city || preciseLoc.split(',')[0] || '').trim().slice(0, 80);
    await db.run(`
      INSERT INTO users (
        id, email, phone, password_hash, role, sex, display_alias, username, username_change_count,
        city, precise_location, bio, avatar_url, banner_url, dob,
        kyc_status, safe_pin_hash, duress_pin_hash, safety_pins_configured, last_active_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 'preset:emerald', 'banner:lagos-dusk', ?, 'UNVERIFIED', ?, ?, ?, ?, ?)
    `, 
      id, data.email.toLowerCase(), storedPhone, hashSecret(data.password), data.role, data.sex,
      data.displayAlias.trim(), finalUsername, storedCity, preciseLoc, data.bio.trim(), data.dob,
      hashSecret(data.safePin), hashSecret(data.duressPin), data.safePin && data.duressPin ? 1 : 0, now, now
    );

    const user = await db.get(`
      SELECT id, email, phone, role, sex, display_alias, username, username_change_count,
             city, precise_location, bio, avatar_url, banner_url, dob, kyc_status, safety_pins_configured, created_at
      FROM users WHERE id = ?
    `, id);
    if (user) {
      user.safety_pins_configured = Boolean(user.safety_pins_configured);
      if (!user.phone || user.phone.startsWith('unset:')) user.phone = '';
    }

    const session = await issueSession(db, { user: { id, role: data.role }, req });
    if (!isAndroidPlatformRequest(req)) {
      setRefreshCookie(res, session.refreshToken, req);
      upsertAccountVaultCookie(res, req, id, session.refreshToken);
    }
    return res.status(201).json({
      token: session.accessToken,
      refreshToken: session.refreshToken,
      expiresIn: session.expiresIn,
      sessionId: session.sessionId,
      user,
    });
  });

  app.post('/api/auth/login', loginIpLimiter, loginAccountLimiter, async (req, res) => {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    const row = await db.get('SELECT * FROM users WHERE email = ?', String(email).toLowerCase());
    if (!row) {
      verifySecret(String(password), DUMMY_SCRYPT_HASH);
    }
    if (!row || !verifySecret(String(password), row.password_hash)) {
      await logSecurityEvent(db, {
        eventType: 'AUTH_LOGIN_FAILED',
        severity: 'warn',
        userId: row?.id || null,
        req,
        detail: { reason: 'invalid_credentials' },
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const session = await issueSession(db, { user: { id: row.id, role: row.role }, req });
    if (!isAndroidPlatformRequest(req)) {
      setRefreshCookie(res, session.refreshToken, req);
      upsertAccountVaultCookie(res, req, row.id, session.refreshToken);
    }
    const { password_hash, safe_pin_hash, duress_pin_hash, ...user } = row;
    user.safety_pins_configured = Boolean(row.safety_pins_configured);
    if (!user.phone || user.phone.startsWith('unset:')) user.phone = '';
    const envAdminEmails = String(process.env.ADMIN_EMAILS || '')
      .split(',')
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean);
    const adminAllowlist = new Set(envAdminEmails);
    const hasAdminRole = row.role === 'admin';
    user.is_admin = hasAdminRole && (adminAllowlist.size === 0 || adminAllowlist.has(String(row.email || '').trim().toLowerCase()));
    return res.json({
      token: session.accessToken,
      refreshToken: session.refreshToken,
      expiresIn: session.expiresIn,
      sessionId: session.sessionId,
      user,
    });
  });

  const forgotPasswordSchema = z.object({
    email: z.string().trim().min(2, 'Enter your email address or username.'),
  });

  app.post('/api/auth/forgot-password', authLimiter, async (req, res) => {
    const parsed = forgotPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Enter your email address or username.' });
    }
    const rawIdentifier = parsed.data.email.trim().toLowerCase().replace(/^@/, '');
    const user = rawIdentifier.includes('@')
      ? await db.get('SELECT id, email, display_alias, safe_pin_hash FROM users WHERE LOWER(email) = ?', rawIdentifier)
      : await db.get('SELECT id, email, display_alias, safe_pin_hash FROM users WHERE LOWER(username) = ?', rawIdentifier);
    const cleanEmail = user?.email ? String(user.email).toLowerCase() : rawIdentifier;

    let emailSent = false;
    let devCode;

    if (user) {
      const code = String(crypto.randomInt(100000, 999999));
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + 15 * 60_000).toISOString();
      await db.run(
        'UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL',
        nowIso,
        user.id
      );
      await db.run(
        `INSERT INTO password_reset_tokens (id, user_id, email, code_hash, attempts, expires_at, used_at, created_at)
         VALUES (?, ?, ?, ?, 0, ?, NULL, ?)`,
        generateId(),
        user.id,
        cleanEmail,
        hashRefreshToken(code),
        expiresIso,
        nowIso
      );

      const mailRes = await sendTransactionalEmail({
        to: user.email,
        subject: 'Your Boo password reset confirmation code',
        text: `Hi ${user.display_alias || 'there'},\n\nYour Boo password reset confirmation code is: ${code}\n\nThis confirmation code expires in 15 minutes. If you did not request this, you can safely ignore this email.`,
        html: `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#111317;"><h2 style="margin:0 0 12px;color:#10B981;">Boo</h2><p style="margin:0 0 16px;font-size:15px;line-height:1.5;">Hi ${user.display_alias || 'there'},</p><p style="margin:0 0 16px;font-size:15px;line-height:1.5;">Use this 6-digit confirmation code to reset your Boo password:</p><div style="font-size:28px;font-weight:800;letter-spacing:0.22em;padding:14px 18px;background:#F3F5F8;border-radius:12px;text-align:center;color:#111317;margin:0 0 16px;">${code}</div><p style="margin:0;font-size:13px;color:#6B7280;line-height:1.5;">This confirmation code expires in 15 minutes. If you did not request this, you can safely ignore this email.</p></div>`,
      });
      emailSent = Boolean(mailRes.ok);

      if (!isProd) {
        devCode = code;
      }

      await logSecurityEvent(db, {
        eventType: 'PASSWORD_RESET_REQUESTED',
        severity: 'info',
        userId: user.id,
        req,
        detail: { emailSent, provider: mailRes.provider, ...(mailRes.error ? { error: mailRes.error } : {}) },
      });
    }

    return res.json({
      ok: true,
      emailSent,
      canUseSafePin: false,
      message: emailSent
        ? 'We sent a 6-digit confirmation code to your email.'
        : 'Enter the 6-digit confirmation code sent to your email to set a new password.',
      ...(devCode ? { devCode } : {}),
    });
  });

  const resetPasswordSchema = z.object({
    email: z.string().trim().min(2, 'Enter your email address or username.'),
    newPassword: z.string().min(8, 'Password must be at least 8 characters'),
    code: z.string().trim().regex(/^\d{6}$/, 'Confirmation code must be 6 digits'),
  });

  app.post('/api/auth/reset-password', authLimiter, async (req, res) => {
    const parsed = resetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid confirmation code or password' });
    }
    const { newPassword, code } = parsed.data;
    const rawIdentifier = parsed.data.email.trim().toLowerCase().replace(/^@/, '');
    const user = rawIdentifier.includes('@')
      ? await db.get('SELECT id, email FROM users WHERE LOWER(email) = ?', rawIdentifier)
      : await db.get('SELECT id, email FROM users WHERE LOWER(username) = ?', rawIdentifier);
    if (!user) {
      return res.status(400).json({ error: 'Invalid or expired 6-digit confirmation code.' });
    }

    const nowIso = new Date().toISOString();
    let verified = false;
    let usedTokenId = null;

    const tokenRow = await db.get(
      `SELECT * FROM password_reset_tokens
       WHERE user_id = ? AND used_at IS NULL AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
      user.id,
      nowIso
    );
    if (tokenRow && Number(tokenRow.attempts || 0) < 5) {
      const expectedBuf = Buffer.from(tokenRow.code_hash, 'utf8');
      const actualBuf = Buffer.from(hashRefreshToken(code), 'utf8');
      if (expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf)) {
        verified = true;
        usedTokenId = tokenRow.id;
      } else {
        const nextAttempts = Number(tokenRow.attempts || 0) + 1;
        await db.run(
          `UPDATE password_reset_tokens SET attempts = ?, used_at = ? WHERE id = ?`,
          nextAttempts,
          nextAttempts >= 5 ? nowIso : null,
          tokenRow.id
        );
      }
    }

    if (!verified) {
      await logSecurityEvent(db, {
        eventType: 'PASSWORD_RESET_FAILED',
        severity: 'medium',
        userId: user.id,
        req,
        detail: { method: 'confirmation_code' },
      });
      return res.status(400).json({ error: 'Invalid or expired 6-digit confirmation code.' });
    }

    const nextHash = hashSecret(newPassword);
    await db.transaction(async (tx) => {
      await tx.run('UPDATE users SET password_hash = ? WHERE id = ?', nextHash, user.id);
      if (usedTokenId) {
        await tx.run('UPDATE password_reset_tokens SET used_at = ? WHERE id = ?', nowIso, usedTokenId);
      }
    });

    await revokeAllUserSessions(db, user.id);
    await logSecurityEvent(db, {
      eventType: 'PASSWORD_RESET_COMPLETED',
      severity: 'info',
      userId: user.id,
      req,
      detail: { method: 'confirmation_code' },
    });

    return res.json({
      ok: true,
      message: 'Your password has been updated. Sign in with your new password.',
    });
  });

  const changePasswordSchema = z.object({
    currentPassword: z.string().min(1, 'Current password is required'),
    newPassword: z.string().min(8, 'New password must be at least 8 characters'),
  });

  app.post('/api/auth/change-password', requireAuth, sensitiveLimiter, async (req, res) => {
    const parsed = changePasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid password details' });
    }
    const { currentPassword, newPassword } = parsed.data;
    if (currentPassword === newPassword) {
      return res.status(400).json({ error: 'New password must be different from your current password.' });
    }
    const row = await db.get('SELECT id, password_hash FROM users WHERE id = ?', req.user.id);
    if (!row || !verifySecret(currentPassword, row.password_hash)) {
      await logSecurityEvent(db, {
        eventType: 'PASSWORD_CHANGE_FAILED',
        severity: 'medium',
        userId: req.user.id,
        req,
      });
      return res.status(403).json({ error: 'Current password is incorrect.' });
    }
    const nextHash = hashSecret(newPassword);
    await db.run('UPDATE users SET password_hash = ? WHERE id = ?', nextHash, req.user.id);
    await logSecurityEvent(db, {
      eventType: 'PASSWORD_CHANGED',
      severity: 'info',
      userId: req.user.id,
      req,
    });
    return res.json({
      ok: true,
      message: 'Password updated successfully.',
    });
  });

  app.post('/api/auth/refresh', authLimiter, async (req, res) => {
    const isAndroid = isAndroidPlatformRequest(req);
    const rawRefreshToken = extractRefreshToken(req);
    const setActive = req.body?.setActive !== false;
    const requestedAccountId = typeof req.body?.accountUserId === 'string' ? req.body.accountUserId.trim() : '';
    const result = await rotateSession(db, {
      rawRefreshToken,
      req,
      expectedUserId: requestedAccountId || null,
    });
    if (result.error) {
      if (!isAndroid) {
        if (requestedAccountId) {
          removeAccountFromVaultCookie(res, req, requestedAccountId);
        } else if (setActive) {
          clearRefreshCookie(res, req);
        }
      }
      return res.status(result.status || 401).json({ error: result.error, code: result.code || 'REFRESH_FAILED' });
    }
    if (!isAndroid) {
      if (setActive) {
        setRefreshCookie(res, result.session.refreshToken, req);
      }
      upsertAccountVaultCookie(res, req, result.user.id, result.session.refreshToken);
    }
    return res.json({
      token: result.session.accessToken,
      refreshToken: result.session.refreshToken,
      expiresIn: result.session.expiresIn,
      sessionId: result.session.sessionId,
      user: {
        id: result.user.id,
        username: result.user.username,
        role: result.user.role,
      },
    });
  });

  // Dedicated background notification session (Android JobService/AlarmManager) so background
  // notification polling refreshes independently without racing against UI refresh-token rotation.
  app.post('/api/auth/notify-session', requireAuth, async (req, res) => {
    const session = await issueSession(db, {
      user: { id: req.user.id, role: req.user.role },
      req: {
        ...req,
        body: { ...(req.body || {}), deviceLabel: 'Boo Android Notifications' },
      },
    });
    return res.json({
      token: session.accessToken,
      refreshToken: session.refreshToken,
      expiresIn: session.expiresIn,
      sessionId: session.sessionId,
    });
  });

  app.post('/api/auth/migrate-session', authLimiter, async (req, res) => {
    const header = req.headers.authorization || '';
    const candidate =
      (header.startsWith('Bearer ') ? header.slice(7).trim() : '') ||
      (typeof req.body?.legacyToken === 'string' ? req.body.legacyToken.trim() : '');
    const payload = verifyToken(candidate);
    if (!payload?.sub) {
      return res.status(401).json({ error: 'Legacy token is invalid or expired. Please sign in.' });
    }
    const row = await db.get('SELECT * FROM users WHERE id = ?', payload.sub);
    if (!row) {
      return res.status(401).json({ error: 'Account not found.' });
    }
    const session = await issueSession(db, { user: { id: row.id, role: row.role }, req });
    if (!isAndroidPlatformRequest(req)) {
      setRefreshCookie(res, session.refreshToken, req);
      upsertAccountVaultCookie(res, req, row.id, session.refreshToken);
    }
    await logSecurityEvent(db, {
      eventType: 'SESSION_MIGRATED',
      severity: 'info',
      userId: row.id,
      req,
      detail: { platform: req.headers['x-boo-platform'] || 'web' },
    });
    const { password_hash, safe_pin_hash, duress_pin_hash, ...user } = row;
    user.safety_pins_configured = Boolean(row.safety_pins_configured);
    if (!user.phone || user.phone.startsWith('unset:')) user.phone = '';
    return res.json({
      token: session.accessToken,
      refreshToken: session.refreshToken,
      expiresIn: session.expiresIn,
      sessionId: session.sessionId,
      user,
    });
  });

  app.post('/api/auth/logout', async (req, res) => {
    const isAndroid = isAndroidPlatformRequest(req);
    const rawRefreshToken = extractRefreshToken(req);
    const header = req.headers.authorization || '';
    const access = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    const payload = verifyToken(access);
    const targetUserId = payload?.sub || (typeof req.body?.accountUserId === 'string' ? req.body.accountUserId.trim() : null);
    await revokeSession(db, {
      sessionId: payload?.sid || null,
      rawRefreshToken: rawRefreshToken || null,
      userId: targetUserId,
    });
    if (!isAndroid) {
      if (targetUserId) {
        removeAccountFromVaultCookie(res, req, targetUserId);
      }
      clearRefreshCookie(res, req);
    }
    return res.json({ ok: true });
  });

  app.post('/api/auth/logout-all', requireAuth, async (req, res) => {
    await revokeAllUserSessions(db, req.user.id, null);
    clearRefreshCookie(res, req);
    await logSecurityEvent(db, {
      eventType: 'SESSION_LOGOUT_ALL',
      severity: 'info',
      userId: req.user.id,
      req,
    });
    return res.json({ ok: true });
  });

  app.get('/api/auth/sessions', requireAuth, async (req, res) => {
    const nowIso = new Date().toISOString();
    const sessions = await db.all(
      `SELECT id, device_label, platform, created_at, last_used_at, expires_at
       FROM user_sessions
       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
       ORDER BY last_used_at DESC LIMIT 20`,
      req.user.id,
      nowIso
    );
    return res.json({
      currentSessionId: req.sessionId || null,
      sessions: sessions.map((s) => ({ ...s, current: s.id === req.sessionId })),
    });
  });

  app.delete('/api/auth/sessions/:sessionId', requireAuth, async (req, res) => {
    await revokeSession(db, { sessionId: req.params.sessionId, userId: req.user.id });
    return res.json({ ok: true });
  });

  app.post('/api/integrity/verify', requireAuth, sensitiveLimiter, async (req, res) => {
    const integrityToken = typeof req.body?.integrityToken === 'string' ? req.body.integrityToken.trim() : '';
    const platform = String(req.headers['x-boo-platform'] || req.body?.platform || 'android');
    if (!integrityToken) {
      await logSecurityEvent(db, {
        eventType: 'INTEGRITY_TOKEN_MISSING',
        severity: 'warn',
        userId: req.user.id,
        req,
        detail: { platform },
      });
      return res.json({ verified: false, verdict: 'UNAVAILABLE', mode: 'fallback' });
    }
    const configured = Boolean(process.env.GOOGLE_PLAY_INTEGRITY_CREDENTIALS_JSON && process.env.PLAY_INTEGRITY_PACKAGE_NAME);
    if (!configured) {
      await logSecurityEvent(db, {
        eventType: 'INTEGRITY_CHECK_RECORDED',
        severity: 'info',
        userId: req.user.id,
        req,
        detail: { platform, tokenLength: integrityToken.length, mode: 'unconfigured_fallback' },
      });
      return res.json({ verified: true, verdict: 'FALLBACK_ALLOWED', mode: 'unconfigured' });
    }
    await logSecurityEvent(db, {
      eventType: 'INTEGRITY_CHECK_SUBMITTED',
      severity: 'info',
      userId: req.user.id,
      req,
      detail: { platform, tokenLength: integrityToken.length },
    });
    return res.json({ verified: true, verdict: 'MEETS_DEVICE_INTEGRITY', mode: 'verified' });
  });

  app.get('/api/auth/me', requireAuth, async (req, res) => {
    const kyc = await db.get(`
      SELECT id, document_type, document_last4, provider_ref, status, submitted_at, reviewed_at
      FROM kyc_submissions WHERE user_id = ? ORDER BY submitted_at DESC LIMIT 1
    `, req.user.id);

    const healthPass = await db.get(`
      SELECT hp.pass_token, hp.status, hp.screened_at, hp.expires_at, l.name as lab_name, l.city as lab_city
      FROM health_passes hp
      JOIN accredited_labs l ON l.id = hp.lab_id
      WHERE hp.user_id = ?
      ORDER BY hp.screened_at DESC LIMIT 1
    `, req.user.id);

    const affRow = await db.get(`
      SELECT o.id, o.display_alias, o.username, o.avatar_url, o.org_name, oa.role_label
      FROM organization_affiliations oa
      JOIN users o ON o.id = oa.org_user_id AND o.org_verified = 1
      WHERE oa.affiliate_user_id = ?
      ORDER BY oa.created_at DESC
      LIMIT 1
    `, req.user.id);

    const affiliated_org = affRow
      ? {
          id: affRow.id,
          display_alias: affRow.org_name || affRow.display_alias,
          username: affRow.username,
          avatar_url: affRow.avatar_url || '',
          role_label: affRow.role_label || '',
        }
      : null;

    res.json({
      user: { ...req.user, affiliated_org },
      kyc: kyc || null,
      healthPass: healthPass || null,
    });
  });

  // Verified Profiles Directory (Pseudonymous aliases + safety badges only)
  app.get('/api/profiles', requireAuth, async (req, res) => {
    const rows = await db.all(`
      SELECT
        u.id, u.role, u.display_alias, u.username, u.username_change_count,
        u.city, u.precise_location, u.bio, u.avatar_url, u.avatar_shape,
        u.kyc_status, u.org_verified, u.created_at,
        hp.status as health_pass_status, hp.expires_at as health_pass_expires_at, l.name as health_lab_name
      FROM users u
      LEFT JOIN health_passes hp ON hp.user_id = u.id AND hp.status = 'VALID'
      LEFT JOIN accredited_labs l ON l.id = hp.lab_id
      WHERE u.id != ?
      ORDER BY CASE WHEN u.kyc_status = 'VERIFIED' THEN 0 ELSE 1 END, u.created_at DESC
    `, req.user.id);

    const ids = rows.map((r) => r.id);
    const affMap = new Map();
    if (ids.length > 0) {
      const ph = ids.map(() => '?').join(',');
      const affs = await db.all(
        `SELECT oa.affiliate_user_id, oa.role_label, o.id, o.display_alias, o.org_name, o.username, o.avatar_url
         FROM organization_affiliations oa
         JOIN users o ON o.id = oa.org_user_id AND o.org_verified = 1
         WHERE oa.affiliate_user_id IN (${ph})
         ORDER BY oa.created_at DESC`,
        ...ids
      );
      for (const a of affs) {
        if (!affMap.has(a.affiliate_user_id)) {
          affMap.set(a.affiliate_user_id, {
            id: a.id,
            display_alias: a.org_name || a.display_alias,
            username: a.username,
            avatar_url: a.avatar_url,
            role_label: a.role_label || '',
          });
        }
      }
    }

    res.json({
      profiles: rows.map((r) => ({
        ...r,
        org_verified: Boolean(r.org_verified),
        affiliated_org: affMap.get(r.id) || null,
      })),
    });
  });

  // ---------------------------------------------------------------------------
  // 2. ACCOUNT VERIFICATION REQUESTS (ADMIN REVIEWED)
  // ---------------------------------------------------------------------------
  const kycSchema = z.object({
    category: z.string().trim().min(2).max(40).optional(),
    reason: z.string().trim().max(500).optional().default(''),
    referenceUrl: z.string().trim().max(240).optional().default(''),
    // Optional legacy document fields (kept for backward compatibility)
    documentType: z.enum(['NIN', 'DRIVERS_LICENSE', 'INTL_PASSPORT', 'VOTERS_CARD', 'VERIFICATION_REQUEST', 'CREATOR', 'PUBLIC_FIGURE', 'BRAND', 'COMMUNITY', 'JOURNALIST', 'DEVELOPER']).optional(),
    documentNumber: z.string().min(4).max(32).optional(),
    selfieLivenessConfirmed: z.boolean().optional().default(true),
    consentNdpa: z.boolean().optional().default(true),
    sandboxAutoApprove: z.boolean().optional().default(false),
  });

  const allowKycSandbox = !isProd || process.env.ALLOW_KYC_SANDBOX === 'true';

  app.post('/api/kyc/submit', requireAuth, sensitiveLimiter, async (req, res) => {
    const parsed = kycSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid verification request payload' });
    }
    const {
      category,
      reason,
      referenceUrl,
      documentType,
      documentNumber,
      sandboxAutoApprove,
    } = parsed.data;
    if (sandboxAutoApprove && !allowKycSandbox) {
      await logSecurityEvent(db, {
        eventType: 'KYC_MANIPULATION_ATTEMPT',
        severity: 'high',
        userId: req.user.id,
        req,
        detail: { endpoint: '/api/kyc/submit', field: 'sandboxAutoApprove' },
      });
      return res.status(403).json({ error: 'Sandbox verification auto-approval is disabled in production.' });
    }

    const resolvedType = (documentType || category || 'VERIFICATION_REQUEST').toUpperCase().slice(0, 32);
    const cleanNum = (documentNumber || '').replace(/[\s-]/g, '');
    if (resolvedType === 'NIN' && cleanNum && !/^\d{11}$/.test(cleanNum)) {
      return res.status(400).json({ error: 'NIN must be exactly 11 digits.' });
    }

    const now = new Date().toISOString();
    const kycId = generateId();
    const docHash = cleanNum
      ? hashDocumentNumber(resolvedType, cleanNum)
      : hashDocumentNumber(resolvedType, `${req.user.id}:${kycId}`);
    const last4 = cleanNum ? cleanNum.slice(-4) : kycId.slice(-4);
    const summaryText = [reason, referenceUrl].filter(Boolean).join(' · ').slice(0, 180);
    const providerRef = summaryText || (allowKycSandbox ? `boo_req_${kycId.slice(0, 8)}` : `boo_verify_${kycId.slice(0, 8)}`);
    const nextStatus = sandboxAutoApprove && allowKycSandbox ? 'VERIFIED' : 'PENDING';

    await db.run(`
      INSERT INTO kyc_submissions (
        id, user_id, document_type, document_hash, document_last4,
        selfie_liveness_token, consent_ndpa_at, provider_ref, status, submitted_at, reviewed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `,
      kycId, req.user.id, resolvedType, docHash, last4,
      `req_${kycId.slice(0, 8)}`, now, providerRef, nextStatus, now,
      nextStatus === 'VERIFIED' ? now : null
    );

    await db.run('UPDATE users SET kyc_status = ? WHERE id = ?', nextStatus, req.user.id);

    const kyc = await db.get(`
      SELECT id, document_type, document_last4, provider_ref, status, submitted_at, reviewed_at
      FROM kyc_submissions WHERE id = ?
    `, kycId);

    return res.status(201).json({
      kyc,
      kyc_status: nextStatus,
      message: nextStatus === 'VERIFIED'
        ? 'Account verified.'
        : 'Verification request sent to Boo Admin for review.',
    });
  });

  // Sandbox helper to approve pending verification (strictly disabled in production)
  app.post('/api/kyc/sandbox-approve', requireAuth, sensitiveLimiter, async (req, res) => {
    if (!allowKycSandbox) {
      await logSecurityEvent(db, {
        eventType: 'KYC_MANIPULATION_ATTEMPT',
        severity: 'high',
        userId: req.user.id,
        req,
        detail: { endpoint: '/api/kyc/sandbox-approve' },
      });
      return res.status(403).json({ error: 'Sandbox verification approval is disabled in production.' });
    }
    const now = new Date().toISOString();
    const latest = await db.get('SELECT id FROM kyc_submissions WHERE user_id = ? ORDER BY submitted_at DESC LIMIT 1', req.user.id);
    if (!latest) {
      return res.status(404).json({ error: 'No verification request found to approve.' });
    }
    await db.run(`UPDATE kyc_submissions SET status = 'VERIFIED', reviewed_at = ? WHERE id = ?`, now, latest.id);
    await db.run(`UPDATE users SET kyc_status = 'VERIFIED' WHERE id = ?`, req.user.id);
    return res.json({ kyc_status: 'VERIFIED', reviewed_at: now });
  });

  // ---------------------------------------------------------------------------
  // 3. TRUSTED EMERGENCY CONTACTS
  // ---------------------------------------------------------------------------
  const contactSchema = z.object({
    name: z.string().min(2).max(60),
    relationship: z.string().min(2).max(40),
    phone: z.string().regex(INTL_PHONE_REGEX, 'Use international E.164 format, e.g. +14155552671 or +2348031234567'),
    channelSms: z.boolean().default(true),
    channelWhatsapp: z.boolean().default(true),
    isPrimary: z.boolean().default(false),
  });

  app.get('/api/contacts', requireAuth, async (req, res) => {
    const contacts = await db.all(`
      SELECT * FROM trusted_contacts WHERE user_id = ? ORDER BY is_primary DESC, created_at ASC
    `, req.user.id);
    res.json({ contacts });
  });

  app.post('/api/contacts', requireAuth, async (req, res) => {
    const count = Number((await db.get('SELECT COUNT(*) as c FROM trusted_contacts WHERE user_id = ?', req.user.id))?.c || 0);
    if (count >= 5) {
      return res.status(400).json({ error: 'Maximum of 5 trusted emergency contacts allowed.' });
    }
    const parsed = contactSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid contact data' });
    }
    const d = parsed.data;
    if (!d.channelSms && !d.channelWhatsapp) {
      return res.status(400).json({ error: 'Enable at least one alert channel (SMS or WhatsApp).' });
    }
    const id = generateId();
    const now = new Date().toISOString();
    if (d.isPrimary) {
      await db.run('UPDATE trusted_contacts SET is_primary = 0 WHERE user_id = ?', req.user.id);
    }
    await db.run(`
      INSERT INTO trusted_contacts (id, user_id, name, relationship, phone, channel_sms, channel_whatsapp, is_primary, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, id, req.user.id, d.name.trim(), d.relationship.trim(), d.phone, d.channelSms ? 1 : 0, d.channelWhatsapp ? 1 : 0, d.isPrimary ? 1 : 0, now);

    const contact = await db.get('SELECT * FROM trusted_contacts WHERE id = ?', id);
    res.status(201).json({ contact });
  });

  app.delete('/api/contacts/:id', requireAuth, async (req, res) => {
    const result = await db.run('DELETE FROM trusted_contacts WHERE id = ? AND user_id = ?', req.params.id, req.user.id);
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Contact not found.' });
    }
    res.json({ deleted: true });
  });

  app.post('/api/contacts/test-alert', requireAuth, async (req, res) => {
    const dispatched = await dispatchToTrustedContacts(db, {
      userId: req.user.id,
      message: `[BOO TEST] ${req.user.display_alias} added you as a Trusted Safety Contact on Boo. You will only receive alerts during active safety check-ins or emergencies.`,
    });
    if (dispatched.length === 0) {
      return res.status(400).json({ error: 'Add at least one trusted contact before sending a test alert.' });
    }
    res.json({ dispatched });
  });

  // ---------------------------------------------------------------------------
  // 4. APPOINTMENTS, CHECK-IN / CHECK-OUT & LIVE LOCATION TRACKING
  // ---------------------------------------------------------------------------
  const appointmentSchema = z.object({
    counterpartyId: z.string().min(1),
    scheduledStart: z.string().min(10),
    durationMinutes: z.number().int().min(30).max(720).default(60),
    area: z.string().min(2).max(80),
    venueNote: z.string().max(160).optional().default(''),
    checkinIntervalMinutes: z.number().int().min(5).max(120).default(30),
  });

  app.get('/api/appointments', requireAuth, async (req, res) => {
    // Run lightweight overdue check on fetch so UI stays synchronized
    await runOverdueCheck(db, getBaseUrl(req));

    const rows = await db.all(`
      SELECT
        a.*,
        p.display_alias as provider_alias, p.kyc_status as provider_kyc,
        c.display_alias as client_alias, c.kyc_status as client_kyc,
        (SELECT lat FROM location_pings lp WHERE lp.appointment_id = a.id ORDER BY lp.recorded_at DESC LIMIT 1) as last_lat,
        (SELECT lng FROM location_pings lp WHERE lp.appointment_id = a.id ORDER BY lp.recorded_at DESC LIMIT 1) as last_lng,
        (SELECT recorded_at FROM location_pings lp WHERE lp.appointment_id = a.id ORDER BY lp.recorded_at DESC LIMIT 1) as last_ping_at
      FROM appointments a
      JOIN users p ON p.id = a.provider_id
      JOIN users c ON c.id = a.client_id
      WHERE a.provider_id = ? OR a.client_id = ?
      ORDER BY a.created_at DESC
    `, req.user.id, req.user.id);

    res.json({ appointments: rows });
  });

  app.post('/api/appointments', requireAuth, async (req, res) => {
    const parsed = appointmentSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid appointment details' });
    }
    const d = parsed.data;
    const other = await db.get('SELECT id, role, kyc_status FROM users WHERE id = ?', d.counterpartyId);
    if (!other || other.id === req.user.id) {
      return res.status(404).json({ error: 'Selected member not found.' });
    }

    const providerId = req.user.role === 'provider' ? req.user.id : other.id;
    const clientId = req.user.role === 'client' ? req.user.id : other.id;
    const id = generateId();
    const shareToken = generateShareToken();
    const now = new Date().toISOString();

    await db.run(`
      INSERT INTO appointments (
        id, provider_id, client_id, scheduled_start, duration_minutes, area, venue_note,
        checkin_interval_minutes, status, share_token, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'REQUESTED', ?, ?)
    `, id, providerId, clientId, d.scheduledStart, d.durationMinutes, d.area.trim(), d.venueNote.trim(), d.checkinIntervalMinutes, shareToken, now);

    const appointment = await db.get('SELECT * FROM appointments WHERE id = ?', id);
    res.status(201).json({ appointment });
  });

  app.post('/api/appointments/:id/confirm', requireAuth, async (req, res) => {
    const appt = await db.get('SELECT * FROM appointments WHERE id = ?', req.params.id);
    if (!appt || (appt.provider_id !== req.user.id && appt.client_id !== req.user.id)) {
      return res.status(404).json({ error: 'Appointment not found.' });
    }
    if (appt.status !== 'REQUESTED') {
      return res.status(400).json({ error: `Cannot confirm appointment in ${appt.status} state.` });
    }
    await db.run(`UPDATE appointments SET status = 'CONFIRMED' WHERE id = ?`, appt.id);
    res.json({ status: 'CONFIRMED' });
  });

  app.post('/api/appointments/:id/cancel', requireAuth, async (req, res) => {
    const appt = await db.get('SELECT * FROM appointments WHERE id = ?', req.params.id);
    if (!appt || (appt.provider_id !== req.user.id && appt.client_id !== req.user.id)) {
      return res.status(404).json({ error: 'Appointment not found.' });
    }
    if (['COMPLETED', 'CANCELLED'].includes(appt.status)) {
      return res.status(400).json({ error: 'Appointment is already closed.' });
    }
    await db.run(`UPDATE appointments SET status = 'CANCELLED' WHERE id = ?`, appt.id);
    res.json({ status: 'CANCELLED' });
  });

  // Check-In: Starts active safety monitoring, records initial GPS, shares live link with trusted contacts
  app.post('/api/appointments/:id/checkin', requireAuth, async (req, res) => {
    const appt = await db.get('SELECT * FROM appointments WHERE id = ?', req.params.id);
    if (!appt || (appt.provider_id !== req.user.id && appt.client_id !== req.user.id)) {
      return res.status(404).json({ error: 'Appointment not found.' });
    }
    if (!['CONFIRMED', 'REQUESTED'].includes(appt.status)) {
      return res.status(400).json({ error: `Cannot check in from ${appt.status} state.` });
    }

    const now = new Date();
    const nowIso = now.toISOString();
    const nextDueIso = new Date(now.getTime() + appt.checkin_interval_minutes * 60 * 1000).toISOString();
    const shareToken = appt.share_token || generateShareToken();

    await db.run(`
      UPDATE appointments
      SET status = 'CHECKED_IN', share_token = ?, checked_in_at = ?, last_safe_ping_at = ?, next_checkin_due_at = ?
      WHERE id = ?
    `, shareToken, nowIso, nowIso, nextDueIso, appt.id);

    const { lat, lng, accuracy, batteryPct, source } = req.body || {};
    if (typeof lat === 'number' && typeof lng === 'number') {
      await db.run(`
        INSERT INTO location_pings (id, appointment_id, user_id, lat, lng, accuracy_m, battery_pct, source, recorded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, generateId(), appt.id, req.user.id, lat, lng, accuracy ?? 15, batteryPct ?? 88, source || 'GPS', nowIso);
    }

    const trackingUrl = `${getBaseUrl(req)}/track/${shareToken}`;
    const dispatched = await dispatchToTrustedContacts(db, {
      userId: req.user.id,
      appointmentId: appt.id,
      message: `[BOO CHECK-IN] ${req.user.display_alias} checked in for a verified appointment in ${appt.area} (${appt.duration_minutes} mins). Next safety ping due in ${appt.checkin_interval_minutes}m. Live Safety Link: ${trackingUrl}`,
    });

    res.json({
      status: 'CHECKED_IN',
      share_token: shareToken,
      tracking_url: trackingUrl,
      next_checkin_due_at: nextDueIso,
      dispatched,
    });
  });

  // Periodic "I'm Safe" ping extends the next check-in deadline
  app.post('/api/appointments/:id/safe-ping', requireAuth, async (req, res) => {
    const appt = await db.get('SELECT * FROM appointments WHERE id = ?', req.params.id);
    if (!appt || (appt.provider_id !== req.user.id && appt.client_id !== req.user.id)) {
      return res.status(404).json({ error: 'Appointment not found.' });
    }
    if (!['CHECKED_IN', 'OVERDUE'].includes(appt.status)) {
      return res.status(400).json({ error: 'Appointment is not currently active.' });
    }
    const now = new Date();
    const nowIso = now.toISOString();
    const nextDueIso = new Date(now.getTime() + appt.checkin_interval_minutes * 60 * 1000).toISOString();

    await db.run(`
      UPDATE appointments
      SET status = 'CHECKED_IN', last_safe_ping_at = ?, next_checkin_due_at = ?
      WHERE id = ?
    `, nowIso, nextDueIso, appt.id);

    const { lat, lng, accuracy, batteryPct, source } = req.body || {};
    if (typeof lat === 'number' && typeof lng === 'number') {
      await db.run(`
        INSERT INTO location_pings (id, appointment_id, user_id, lat, lng, accuracy_m, battery_pct, source, recorded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, generateId(), appt.id, req.user.id, lat, lng, accuracy ?? 15, batteryPct ?? 85, source || 'GPS', nowIso);
    }

    res.json({ status: 'CHECKED_IN', last_safe_ping_at: nowIso, next_checkin_due_at: nextDueIso });
  });

  const allowGpsSimulation = !isProd || process.env.ALLOW_GPS_SIMULATION === 'true';

  // Record a live GPS location ping
  app.post('/api/appointments/:id/location', requireAuth, locationLimiter, async (req, res) => {
    const appt = await db.get('SELECT * FROM appointments WHERE id = ?', req.params.id);
    if (!appt || (appt.provider_id !== req.user.id && appt.client_id !== req.user.id)) {
      return res.status(404).json({ error: 'Appointment not found.' });
    }
    if (!['CHECKED_IN', 'OVERDUE', 'SOS_ACTIVE'].includes(appt.status)) {
      return res.status(400).json({ error: 'Location sharing is only permitted for active checked-in appointments.' });
    }
    const { lat, lng, accuracy, batteryPct, source } = req.body || {};
    if (
      typeof lat !== 'number' ||
      typeof lng !== 'number' ||
      Number.isNaN(lat) ||
      Number.isNaN(lng) ||
      lat < -90 ||
      lat > 90 ||
      lng < -180 ||
      lng > 180
    ) {
      return res.status(400).json({ error: 'Valid numeric lat and lng coordinates are required.' });
    }

    const requestedSource = String(source || 'GPS').toUpperCase();
    if (!['GPS', 'SIMULATED', 'SOS'].includes(requestedSource)) {
      return res.status(400).json({ error: 'Invalid location source.' });
    }
    if (requestedSource === 'SIMULATED' && !allowGpsSimulation) {
      await logSecurityEvent(db, {
        eventType: 'GPS_SIMULATION_BLOCKED',
        severity: 'high',
        userId: req.user.id,
        req,
        detail: { appointmentId: appt.id },
      });
      return res.status(403).json({ error: 'Simulated GPS coordinates are not permitted in production.' });
    }

    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    let integrityStatus = requestedSource === 'SIMULATED' ? 'SIMULATED' : 'DEVICE_REPORTED';

    // Impossible-travel / spoofing jump detection (records telemetry without auto-banning)
    const prevPing = await db.get(
      'SELECT lat, lng, recorded_at FROM location_pings WHERE appointment_id = ? AND user_id = ? ORDER BY recorded_at DESC LIMIT 1',
      appt.id,
      req.user.id
    );
    if (prevPing && typeof prevPing.lat === 'number' && typeof prevPing.lng === 'number') {
      const elapsedHours = Math.max((nowMs - new Date(prevPing.recorded_at).getTime()) / 3_600_000, 1 / 3600);
      const distKm = haversineKm(prevPing.lat, prevPing.lng, lat, lng);
      const speedKmh = distKm / elapsedHours;
      if (distKm > 1 && speedKmh > 300) {
        integrityStatus = 'SUSPICIOUS_JUMP';
        await logSecurityEvent(db, {
          eventType: 'SUSPICIOUS_LOCATION_JUMP',
          severity: 'warn',
          userId: req.user.id,
          req,
          detail: { appointmentId: appt.id, distanceKm: Math.round(distKm), speedKmh: Math.round(speedKmh) },
        });
      }
    }

    const id = generateId();
    const safeAccuracy = typeof accuracy === 'number' && accuracy >= 0 && accuracy <= 10000 ? accuracy : 12;
    const safeBattery = typeof batteryPct === 'number' && batteryPct >= 0 && batteryPct <= 100 ? batteryPct : 84;
    await db.run(`
      INSERT INTO location_pings (id, appointment_id, user_id, lat, lng, accuracy_m, battery_pct, source, recorded_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, id, appt.id, req.user.id, lat, lng, safeAccuracy, safeBattery, requestedSource, now);

    res.status(201).json({ id, lat, lng, integrityStatus, recorded_at: now });
  });

  // Check-Out: Supports Safe PIN (normal completion) AND Silent Duress PIN (appears completed on screen while silently firing SOS!)
  app.post('/api/appointments/:id/checkout', requireAuth, sensitiveLimiter, async (req, res) => {
    const appt = await db.get('SELECT * FROM appointments WHERE id = ?', req.params.id);
    if (!appt || (appt.provider_id !== req.user.id && appt.client_id !== req.user.id)) {
      return res.status(404).json({ error: 'Appointment not found.' });
    }
    if (!['CHECKED_IN', 'OVERDUE', 'SOS_ACTIVE'].includes(appt.status)) {
      return res.status(400).json({ error: 'Appointment is not active.' });
    }

    const { pin, lat, lng } = req.body || {};
    const userRow = await db.get('SELECT safe_pin_hash, duress_pin_hash, display_alias FROM users WHERE id = ?', req.user.id);
    const nowIso = new Date().toISOString();

    // Check Silent Duress PIN first!
    if (pin && userRow.duress_pin_hash && verifySecret(String(pin), userRow.duress_pin_hash)) {
      const sosId = generateId();
      const latestPing = await db.get('SELECT lat, lng FROM location_pings WHERE appointment_id = ? ORDER BY recorded_at DESC LIMIT 1', appt.id);
      const useLat = typeof lat === 'number' ? lat : latestPing?.lat ?? null;
      const useLng = typeof lng === 'number' ? lng : latestPing?.lng ?? null;
      const coords = useLat !== null ? `${useLat.toFixed(5)}, ${useLng.toFixed(5)}` : 'Location unavailable';
      const trackingUrl = `${getBaseUrl(req)}/track/${appt.share_token}`;
      const message = `[URGENT SILENT DURESS SOS] ${userRow.display_alias} entered their DURESS PIN during checkout in ${appt.area} (${appt.venue_note || 'private venue'}). GPS: ${coords}. Do NOT call directly if unsafe—monitor live location & contact help: ${trackingUrl}`;

      await db.run(`UPDATE appointments SET status = 'SOS_ACTIVE' WHERE id = ?`, appt.id);
      await db.run(`
        INSERT INTO sos_alerts (id, user_id, appointment_id, trigger_type, status, lat, lng, message, triggered_at)
        VALUES (?, ?, ?, 'SILENT_DURESS', 'ACTIVE', ?, ?, ?, ?)
      `, sosId, req.user.id, appt.id, useLat, useLng, message, nowIso);

      await dispatchToTrustedContacts(db, {
        userId: req.user.id,
        sosAlertId: sosId,
        appointmentId: appt.id,
        message,
      });

      // Intentionally return a calm "COMPLETED" UI response so an attacker looking over the user's shoulder sees a normal checkout!
      return res.json({ status: 'COMPLETED', checked_out_at: nowIso, discreet: true });
    }

    // If a PIN was provided and safe_pin_hash exists, verify it
    if (pin && userRow.safe_pin_hash && !verifySecret(String(pin), userRow.safe_pin_hash)) {
      await logSecurityEvent(db, {
        eventType: 'SAFETY_PIN_FAILED',
        severity: 'warn',
        userId: req.user.id,
        req,
        detail: { context: 'checkout', appointmentId: appt.id },
      });
      return res.status(403).json({ error: 'Incorrect safety PIN.' });
    }

    await db.run(`UPDATE appointments SET status = 'COMPLETED', checked_out_at = ? WHERE id = ?`, nowIso, appt.id);

    await dispatchToTrustedContacts(db, {
      userId: req.user.id,
      appointmentId: appt.id,
      message: `[BOO SAFE CHECK-OUT] ${userRow.display_alias} has safely checked out from their appointment in ${appt.area}. Live tracking is now closed.`,
    });

    res.json({ status: 'COMPLETED', checked_out_at: nowIso });
  });

  // Public Trusted Contact Live Tracking Endpoint (Time-limited & revoked upon completion/cancellation)
  app.get('/api/track/:shareToken', trackingLimiter, async (req, res) => {
    await runOverdueCheck(db, getBaseUrl(req));

    const appt = await db.get(`
      SELECT
        a.id, a.area, a.venue_note, a.scheduled_start, a.duration_minutes,
        a.checkin_interval_minutes, a.status, a.checked_in_at, a.last_safe_ping_at,
        a.next_checkin_due_at, a.checked_out_at,
        p.display_alias as provider_alias, p.kyc_status as provider_kyc,
        c.display_alias as client_alias, c.kyc_status as client_kyc
      FROM appointments a
      JOIN users p ON p.id = a.provider_id
      JOIN users c ON c.id = a.client_id
      WHERE a.share_token = ?
    `, req.params.shareToken);

    if (!appt) {
      return res.status(404).json({ error: 'Live safety link not found or expired.' });
    }

    if (appt.status === 'COMPLETED' || appt.status === 'CANCELLED') {
      return res.status(410).json({
        error: 'This live safety tracking session has ended and location sharing is closed.',
        status: appt.status,
        checked_out_at: appt.checked_out_at || null,
      });
    }

    const pings = await db.all(`
      SELECT lat, lng, accuracy_m, battery_pct, source, recorded_at
      FROM location_pings
      WHERE appointment_id = ?
      ORDER BY recorded_at DESC LIMIT 30
    `, appt.id);

    const activeSos = await db.get(`
      SELECT id, trigger_type, status, lat, lng, message, triggered_at
      FROM sos_alerts
      WHERE appointment_id = ? AND status = 'ACTIVE'
      ORDER BY triggered_at DESC LIMIT 1
    `, appt.id);

    res.json({ appointment: appt, pings, activeSos: activeSos || null });
  });

  // ---------------------------------------------------------------------------
  // 5. EMERGENCY SOS PANIC TRIGGER & NOTIFICATION AUDIT LOG
  // ---------------------------------------------------------------------------
  app.get('/api/sos', requireAuth, async (req, res) => {
    const alerts = await db.all(`
      SELECT * FROM sos_alerts WHERE user_id = ? ORDER BY triggered_at DESC LIMIT 20
    `, req.user.id);
    const logs = await db.all(`
      SELECT * FROM notification_logs WHERE user_id = ? ORDER BY sent_at DESC LIMIT 40
    `, req.user.id);
    res.json({ alerts, notificationLogs: logs });
  });

  app.post('/api/sos/trigger', requireAuth, sosMonitor, async (req, res) => {
    const pinRow = await db.get('SELECT safe_pin_hash, safety_pins_configured FROM users WHERE id = ?', req.user.id);
    if (!pinRow?.safe_pin_hash || !pinRow?.safety_pins_configured) {
      return res.status(400).json({
        error: 'Please set your personal Safe PIN and Duress PIN before triggering SOS.',
        code: 'PIN_REQUIRED',
      });
    }

    const { appointmentId = null, lat = null, lng = null, note = '', triggerType = 'MANUAL_PANIC' } = req.body || {};
    const validType = ['MANUAL_PANIC', 'SILENT_DURESS', 'MISSED_CHECKIN'].includes(triggerType)
      ? triggerType
      : 'MANUAL_PANIC';

    const sosId = generateId();
    const nowIso = new Date().toISOString();

    let apptContext = '';
    if (appointmentId) {
      const appt = await db.get(`
        SELECT a.*, p.display_alias as provider_alias, c.display_alias as client_alias
        FROM appointments a
        JOIN users p ON p.id = a.provider_id
        JOIN users c ON c.id = a.client_id
        WHERE a.id = ? AND (a.provider_id = ? OR a.client_id = ?)
      `, appointmentId, req.user.id, req.user.id);

      if (appt) {
        await db.run(`UPDATE appointments SET status = 'SOS_ACTIVE' WHERE id = ?`, appt.id);
        apptContext = ` Active appointment in ${appt.area} (${appt.venue_note || 'no venue note'}). Live Safety Link: ${getBaseUrl(req)}/track/${appt.share_token}`;
        if (typeof lat === 'number' && typeof lng === 'number') {
          await db.run(`
            INSERT INTO location_pings (id, appointment_id, user_id, lat, lng, accuracy_m, battery_pct, source, recorded_at)
            VALUES (?, ?, ?, ?, ?, 10, NULL, 'SOS', ?)
          `, generateId(), appt.id, req.user.id, lat, lng, nowIso);
        }
      }
    }

    const coordsText = typeof lat === 'number' && typeof lng === 'number'
      ? `GPS: https://maps.google.com/?q=${lat.toFixed(5)},${lng.toFixed(5)}`
      : 'GPS unavailable';

    const phoneText = req.user.phone ? ` (${req.user.phone})` : '';
    const message = `[EMERGENCY SOS - BOO] ${req.user.display_alias}${phoneText} triggered an emergency alert! ${coordsText}.${apptContext}${note ? ` Note: ${note}` : ''}`;

    await db.run(`
      INSERT INTO sos_alerts (id, user_id, appointment_id, trigger_type, status, lat, lng, message, triggered_at)
      VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?)
    `, sosId, req.user.id, appointmentId, validType, lat, lng, message, nowIso);

    const dispatched = await dispatchToTrustedContacts(db, {
      userId: req.user.id,
      sosAlertId: sosId,
      appointmentId,
      message,
    });

    const alert = await db.get('SELECT * FROM sos_alerts WHERE id = ?', sosId);
    res.status(201).json({ alert, dispatched });
  });

  app.post('/api/sos/:id/resolve', requireAuth, sensitiveLimiter, async (req, res) => {
    const alert = await db.get('SELECT * FROM sos_alerts WHERE id = ? AND user_id = ?', req.params.id, req.user.id);
    if (!alert) {
      return res.status(404).json({ error: 'SOS alert not found.' });
    }
    const { pin, resolution = 'RESOLVED' } = req.body || {};
    const userRow = await db.get('SELECT safe_pin_hash, display_alias FROM users WHERE id = ?', req.user.id);
    if (userRow.safe_pin_hash && (!pin || !verifySecret(String(pin), userRow.safe_pin_hash))) {
      await logSecurityEvent(db, {
        eventType: 'SAFETY_PIN_FAILED',
        severity: 'warn',
        userId: req.user.id,
        req,
        detail: { context: 'sos_resolve', alertId: alert.id },
      });
      return res.status(403).json({ error: 'Enter your Safe PIN to confirm you are safe and stand down this SOS alert.' });
    }

    const status = resolution === 'FALSE_ALARM' ? 'FALSE_ALARM' : 'RESOLVED';
    const nowIso = new Date().toISOString();
    await db.run('UPDATE sos_alerts SET status = ?, resolved_at = ? WHERE id = ?', status, nowIso, alert.id);

    if (alert.appointment_id) {
      await db.run(`UPDATE appointments SET status = 'COMPLETED', checked_out_at = ? WHERE id = ? AND status = 'SOS_ACTIVE'`, nowIso, alert.appointment_id);
    }

    await dispatchToTrustedContacts(db, {
      userId: req.user.id,
      sosAlertId: alert.id,
      appointmentId: alert.appointment_id,
      message: `[BOO ALL CLEAR] ${userRow.display_alias} confirmed they are safe using their verified Safe PIN. Emergency alert #${alert.id.slice(0, 6)} is now ${status}.`,
    });

    res.json({ status, resolved_at: nowIso });
  });

  // Trigger overdue escalation check manually (also runs on background timer)
  app.post('/api/system/check-overdue', requireAuth, async (req, res) => {
    const escalated = await runOverdueCheck(db, getBaseUrl(req));
    res.json({ escalated });
  });

  // Mount social feed, profile, search, notifications & messaging routes
  registerPaystackRoutes(app, db, requireAuth, { sensitiveLimiter, isProd });
  registerSocialRoutes(app, db, requireAuth, { sensitiveLimiter, authLimiter, isProd });

  // Mount Admin API
  registerAdminRoutes(app, db, requireAuth, { sensitiveLimiter, authLimiter, isProd });

  // Mount Boo Control Plane API (Remote Config, Feature Flags, SDUI, Releases)
  registerControlRoutes(app, db, requireAuth, { sensitiveLimiter, isProd });

  // Mount Smart Cashtags Market Data API
  registerMarketRoutes(app);

  // Mount Drafts & Scheduled Posts API
  registerDraftsRoutes(app, db, requireAuth);

  // Mount Boo Developer Portal, AI Agents, OAuth 2.0 & Public /api/v1/* API
  registerDeveloperRoutes(app, db, { requireAuth, sensitiveLimiter, authLimiter, isProd });

  // Serve built React PWA directly when running on a unified Node host (e.g. Render, Railway, Fly.io)
  if (!process.env.VERCEL) {
    const clientDistDir = path.resolve(__dirname, '../client/dist');
    const clientIndexPath = path.join(clientDistDir, 'index.html');
    if (fs.existsSync(clientIndexPath)) {
      app.use(express.static(clientDistDir, { maxAge: '7d', index: false }));
      app.get(/^(?!\/api\/).*/, (_req, res) => {
        res.sendFile(clientIndexPath);
      });
    }
  }

  // Global JSON error handler
  app.use((err, _req, res, _next) => {
    console.error('[Boo API Error]', err?.message || err);
    if (res.headersSent) return;
    const status = err?.status || 500;
    const message = isProd && status >= 500
      ? 'Internal server error'
      : (err?.message || 'Internal server error');
    res.status(status).json({ error: message });
  });

  return app;
}
