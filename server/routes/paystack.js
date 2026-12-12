import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { sanitizePublicOrigin } from '../utils/urlSecurity.js';
import * as ledger from '../services/ledger.js';
import { getAllSettings, getSetting, setSetting } from '../services/settings.js';

const PAYSTACK_API = 'https://api.paystack.co';

const id = () => crypto.randomUUID();
const norm = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');

export function isPaystackConfigured() {
  return Boolean(process.env.PAYSTACK_SECRET_KEY);
}

async function paystack(path, { method = 'GET', body } = {}) {
  const resp = await fetch(`${PAYSTACK_API}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
      'Content-Type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.status === false) {
    const err = new Error(data.message || `Paystack request failed (${resp.status})`);
    err.status = resp.status;
    throw err;
  }
  return data.data;
}

/**
 * Webhook must be mounted BEFORE the global JSON parser so we can verify the
 * HMAC signature against the exact raw bytes Paystack sent.
 */
export function registerPaystackWebhook(app, db) {
  app.post('/api/paystack/webhook', express.raw({ type: '*/*', limit: '1mb' }), async (req, res) => {
    const secret = process.env.PAYSTACK_SECRET_KEY;
    const raw = req.body;
    const sig = String(req.headers['x-paystack-signature'] || '');
    if (!secret || !Buffer.isBuffer(raw)) return res.sendStatus(401);
    const expected = crypto.createHmac('sha512', secret).update(raw).digest('hex');
    const a = Buffer.from(expected);
    const b = Buffer.from(sig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);

    let event;
    try {
      event = JSON.parse(raw.toString('utf8'));
    } catch {
      return res.sendStatus(400);
    }
    // Replay/duplicate protection: one row per (provider, event key). Already-processed events are ACKed.
    const eventKey = `${event?.event}:${event?.data?.id ?? ''}:${event?.data?.reference ?? ''}`;
    const payloadHash = crypto.createHash('sha256').update(raw).digest('hex');
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO payment_events (id, provider, event_key, event_type, payload_hash, status, received_at)
       VALUES (?, 'paystack', ?, ?, ?, 'RECEIVED', ?) ON CONFLICT (provider, event_key) DO NOTHING`,
      id(), eventKey, String(event?.event || ''), payloadHash, now
    );
    const rec = await db.get(`SELECT id, status FROM payment_events WHERE provider = 'paystack' AND event_key = ?`, eventKey);
    if (rec?.status === 'PROCESSED') return res.sendStatus(200);
    try {
      await handleEvent(db, event);
      await db.run(`UPDATE payment_events SET status = 'PROCESSED', processed_at = ?, attempts = attempts + 1 WHERE id = ?`, new Date().toISOString(), rec.id);
    } catch (err) {
      console.error('[paystack webhook]', err);
      await db.run(`UPDATE payment_events SET status = 'FAILED', last_error = ?, attempts = attempts + 1 WHERE id = ?`, String(err.message).slice(0, 300), rec.id);
      return res.sendStatus(500); // Paystack will retry
    }
    return res.sendStatus(200);
  });
}

async function ensureWallet(tx, userId) {
  await tx.run(
    `INSERT INTO wallets (user_id, updated_at) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING`,
    userId,
    new Date().toISOString()
  );
}

/** Credit a pending deposit exactly once. */
async function settleDeposit(db, reference, paidKobo) {
  return db.transaction(async (tx) => {
    const row = await tx.get(
      `SELECT * FROM wallet_transactions WHERE reference = ? AND type = 'DEPOSIT'`,
      reference
    );
    if (!row) return { ok: false, reason: 'unknown' };
    if (row.status === 'COMPLETED') return { ok: true, already: true };
    if (Number(paidKobo) !== row.amount_ngn * 100) {
      console.error('[paystack] amount mismatch', reference, paidKobo, row.amount_ngn);
      return { ok: false, reason: 'amount_mismatch' };
    }
    const flip = await tx.run(
      `UPDATE wallet_transactions SET status = 'COMPLETED' WHERE reference = ? AND status = 'PENDING'`,
      reference
    );
    if (!flip?.changes) return { ok: true, already: true };
    await ledger.creditDeposit(tx, { userId: row.user_id, amountKobo: row.amount_ngn * 100, reference });
    return { ok: true };
  });
}

/** Mark a withdrawal done, or fail it and refund the wallet exactly once. */
async function settleWithdrawal(db, reference, success) {
  return db.transaction(async (tx) => {
    const row = await tx.get(
      `SELECT * FROM wallet_transactions WHERE reference = ? AND type = 'WITHDRAWAL'`,
      reference
    );
    if (!row || row.status !== 'PENDING') return;
    const flip = await tx.run(
      `UPDATE wallet_transactions SET status = ? WHERE reference = ? AND status = 'PENDING'`,
      success ? 'COMPLETED' : 'FAILED',
      reference
    );
    if (!flip?.changes) return;
    const args = { userId: row.user_id, amountKobo: row.amount_ngn * 100, reference };
    if (success) await ledger.settleWithdrawal(tx, args);
    else await ledger.releaseWithdrawal(tx, args);
  });
}

async function handleEvent(db, event) {
  const type = event?.event;
  const data = event?.data || {};
  if (type === 'charge.success') {
    await settleDeposit(db, String(data.reference || ''), data.amount);
  } else if (type === 'transfer.success') {
    await settleWithdrawal(db, String(data.reference || ''), true);
  } else if (type === 'transfer.failed' || type === 'transfer.reversed') {
    await settleWithdrawal(db, String(data.reference || ''), false);
  }
}

export function registerPaystackRoutes(app, db, requireAuth, options = {}) {
  const { sensitiveLimiter = (_req, _res, next) => next(), isProd = false } = options;
  const noop = (_req, _res, next) => next();
  const limiter = sensitiveLimiter || noop;

  const requireConfigured = (_req, res, next) => {
    if (!isPaystackConfigured()) return res.status(503).json({ error: 'Payments are not configured yet.' });
    next();
  };

  let bankCache = { ts: 0, banks: [] };
  const getBanks = async () => {
    if (bankCache.banks.length && Date.now() - bankCache.ts < 6 * 3600_000) return bankCache.banks;
    const banks = await paystack('/bank?country=nigeria&perPage=200&currency=NGN');
    bankCache = { ts: Date.now(), banks: banks.map((b) => ({ name: b.name, code: b.code })) };
    return bankCache.banks;
  };

  app.get('/api/paystack/banks', requireAuth, requireConfigured, async (_req, res) => {
    try {
      res.json({ banks: await getBanks() });
    } catch (err) {
      res.status(502).json({ error: 'Could not load banks.' });
    }
  });

  // ---- Deposit (wallet top-up) -------------------------------------------
  const initSchema = z.object({
    amountNgn: z.number().int().min(1000, 'Minimum deposit is ₦1,000').max(10000000),
  });

  app.post('/api/paystack/initialize', requireAuth, requireConfigured, limiter, async (req, res) => {
    const parsed = initSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid amount' });
    const { amountNgn } = parsed.data;
    const reference = `BOO-DEP-${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
    const origin = sanitizePublicOrigin(req, { isProd });
    try {
      const now = new Date().toISOString();
      await db.run(
        `INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
         VALUES (?, ?, 'DEPOSIT', ?, 'PENDING', ?, 'Wallet top-up via Paystack', 'Paystack', ?)`,
        id(),
        req.user.id,
        amountNgn,
        reference,
        now
      );
      const email = req.user.email || `${req.user.id}@users.boosocial.app`;
      const init = await paystack('/transaction/initialize', {
        method: 'POST',
        body: {
          email,
          amount: amountNgn * 100,
          currency: 'NGN',
          reference,
          callback_url: `${origin}/?wallet=1&reference=${reference}`,
          metadata: { userId: req.user.id, purpose: 'wallet_topup' },
        },
      });
      res.status(201).json({ authorizationUrl: init.authorization_url, reference });
    } catch (err) {
      await db.run(`UPDATE wallet_transactions SET status = 'FAILED' WHERE reference = ? AND status = 'PENDING'`, reference);
      console.error('[paystack init]', err.message);
      res.status(502).json({ error: 'Could not start payment. Please try again.' });
    }
  });

  // Called by the client after returning from checkout (webhook is the source of truth).
  app.get('/api/paystack/verify/:reference', requireAuth, requireConfigured, async (req, res) => {
    const reference = String(req.params.reference || '');
    const row = await db.get(
      `SELECT * FROM wallet_transactions WHERE reference = ? AND user_id = ? AND type = 'DEPOSIT'`,
      reference,
      req.user.id
    );
    if (!row) return res.status(404).json({ error: 'Payment not found.' });
    if (row.status === 'PENDING') {
      try {
        const tx = await paystack(`/transaction/verify/${encodeURIComponent(reference)}`);
        if (tx.status === 'success') await settleDeposit(db, reference, tx.amount);
        else if (tx.status === 'failed' || tx.status === 'abandoned') {
          await db.run(`UPDATE wallet_transactions SET status = 'FAILED' WHERE reference = ? AND status = 'PENDING'`, reference);
        }
      } catch (err) {
        console.error('[paystack verify]', err.message);
      }
    }
    const fresh = await db.get('SELECT status, amount_ngn FROM wallet_transactions WHERE reference = ?', reference);
    res.json({ status: fresh.status, amountNgn: fresh.amount_ngn });
  });

  // ---- Withdrawal via Paystack Transfers (overrides the legacy route) -----
  const withdrawSchema = z.object({
    amountNgn: z.number().int().positive().max(10000000),
    bankName: z.string().min(2).max(60),
    accountNumber: z.string().regex(/^\d{10}$/, 'Enter a valid 10-digit Nigerian NUBAN account number'),
    accountName: z.string().max(80).optional(),
  });

  app.post('/api/wallet/withdraw', requireAuth, limiter, async (req, res, next) => {
    if (!isPaystackConfigured()) return next(); // fall back to legacy handler
    const parsed = withdrawSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid withdrawal details' });
    const { amountNgn, bankName, accountNumber } = parsed.data;
    const minKobo = await getSetting(db, 'min_withdrawal_kobo');
    if (amountNgn * 100 < minKobo) {
      return res.status(400).json({ error: `Minimum withdrawal is ₦${(minKobo / 100).toLocaleString('en-NG')}.` });
    }

    let bank;
    let resolvedName;
    try {
      const banks = await getBanks();
      const want = norm(bankName);
      bank = banks.find((b) => norm(b.name) === want) || banks.find((b) => norm(b.name).includes(want) || want.includes(norm(b.name)));
      if (!bank) return res.status(400).json({ error: 'Bank not supported.' });
      const acct = await paystack(`/bank/resolve?account_number=${accountNumber}&bank_code=${bank.code}`);
      resolvedName = acct.account_name;
    } catch (err) {
      return res.status(400).json({ error: 'Could not verify that bank account. Check the details and try again.' });
    }

    const reference = `BOO-WDR-${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
    const last4 = accountNumber.slice(-4);
    const now = new Date().toISOString();

    // Debit first (atomic) and record as PENDING; refunded if the transfer fails.
    let debited = false;
    try {
      debited = await db.transaction(async (tx) => {
      await ensureWallet(tx, req.user.id);
      // Throws INSUFFICIENT_FUNDS → whole transaction (including partial ledger rows) rolls back.
      await ledger.reserveWithdrawal(tx, { userId: req.user.id, amountKobo: amountNgn * 100, reference });
      await tx.run(
        `UPDATE wallets SET bank_name = ?, account_last4 = ?, account_name = ? WHERE user_id = ?`,
        bank.name, last4, resolvedName, req.user.id
      );
      await tx.run(
        `INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
         VALUES (?, ?, 'WITHDRAWAL', ?, 'PENDING', ?, ?, 'Paystack Transfer', ?)`,
        id(), req.user.id, amountNgn, reference, `Payout to ${bank.name} •••• ${last4} (${resolvedName})`, now
      );
      return true;
      });
    } catch (e) {
      if (e.code !== 'INSUFFICIENT_FUNDS') throw e;
    }
    if (!debited) return res.status(400).json({ error: 'Insufficient available balance for this withdrawal.' });

    try {
      const recipient = await paystack('/transferrecipient', {
        method: 'POST',
        body: { type: 'nuban', name: resolvedName, account_number: accountNumber, bank_code: bank.code, currency: 'NGN' },
      });
      await paystack('/transfer', {
        method: 'POST',
        body: { source: 'balance', amount: amountNgn * 100, recipient: recipient.recipient_code, reference, reason: 'Boo wallet withdrawal' },
      });
    } catch (err) {
      console.error('[paystack transfer]', err.message);
      await settleWithdrawal(db, reference, false);
      return res.status(502).json({ error: 'Withdrawal could not be processed. Your balance has been restored.' });
    }

    const wallet = await db.get('SELECT * FROM wallets WHERE user_id = ?', req.user.id);
    res.status(202).json({ wallet, reference, status: 'PENDING' });
  });

  // ---- Ledger-backed balances & admin settings ----------------------------
  app.get('/api/wallet/balances', requireAuth, async (req, res) => {
    const b = await ledger.getBalances(db, req.user.id);
    const minWithdrawalKobo = await getSetting(db, 'min_withdrawal_kobo');
    res.json({
      ...b,
      minWithdrawalKobo,
      withdrawalEligible: b.availableKobo >= minWithdrawalKobo,
    });
  });

  const requireAdmin = (req, res, next) =>
    req.user?.role === 'admin' ? next() : res.status(403).json({ error: 'Admin access required.' });

  app.get('/api/admin/finance/settings', requireAuth, requireAdmin, async (_req, res) => {
    res.json({ settings: await getAllSettings(db) });
  });

  app.put('/api/admin/finance/settings/:key', requireAuth, requireAdmin, limiter, async (req, res) => {
    const body = z.object({ value: z.number().int(), reason: z.string().min(3).max(300) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'value (integer) and reason are required.' });
    try {
      await setSetting(db, req.params.key, body.data.value, { actorId: req.user.id, reason: body.data.reason });
      res.json({ settings: await getAllSettings(db) });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/admin/finance/ledger-integrity', requireAuth, requireAdmin, async (_req, res) => {
    res.json(await ledger.verifyLedgerIntegrity(db));
  });
}
