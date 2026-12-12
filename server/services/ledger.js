import crypto from 'node:crypto';

/**
 * Double-entry ledger. Money is ALWAYS integer kobo.
 *
 * Every posting is a balanced set of DEBIT/CREDIT entries written inside the caller's
 * database transaction. History is append-only; corrections are compensating postings.
 * `ledger_accounts.balance_kobo` is a cache used as an atomic overspend guard; the entries
 * remain authoritative (see verifyLedgerIntegrity).
 *
 * All functions that write take a `tx` from `db.transaction(async (tx) => ...)`.
 */

export class LedgerError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'LedgerError';
    this.code = code;
  }
}

export const SYSTEM = {
  PAYSTACK_CLEARING: 'sys:paystack_clearing', // asset: funds held at Paystack
  BOO_REVENUE: 'sys:boo_revenue',
  PROCESSING_FEES: 'sys:processing_fees',
  REFUND_LIABILITY: 'sys:refund_liability',
  CREATOR_FUND: 'sys:creator_fund',
};

const SYSTEM_DEFS = {
  [SYSTEM.PAYSTACK_CLEARING]: { kind: 'asset', normal: 'DEBIT', nonNeg: 0 },
  [SYSTEM.BOO_REVENUE]: { kind: 'revenue', normal: 'CREDIT', nonNeg: 0 },
  [SYSTEM.PROCESSING_FEES]: { kind: 'expense', normal: 'DEBIT', nonNeg: 0 },
  [SYSTEM.REFUND_LIABILITY]: { kind: 'liability', normal: 'CREDIT', nonNeg: 0 },
  [SYSTEM.CREATOR_FUND]: { kind: 'liability', normal: 'CREDIT', nonNeg: 1 },
};

export const BUCKETS = ['available', 'reserved', 'pending', 'verified'];

export const userAccountCode = (userId, bucket) => {
  if (!BUCKETS.includes(bucket)) throw new LedgerError(`Unknown bucket ${bucket}`, 'BAD_BUCKET');
  return `user:${userId}:${bucket}`;
};

const nowIso = () => new Date().toISOString();

function assertKobo(n, label = 'amount') {
  if (!Number.isSafeInteger(n) || n <= 0) throw new LedgerError(`${label} must be a positive integer (kobo)`, 'BAD_AMOUNT');
}

async function ensureAccount(tx, code) {
  let acct = await tx.get('SELECT * FROM ledger_accounts WHERE code = ?', code);
  if (acct) return acct;
  let def;
  let owner = null;
  if (SYSTEM_DEFS[code]) {
    def = SYSTEM_DEFS[code];
  } else {
    const m = /^user:(.+):(available|reserved|pending|verified)$/.exec(code);
    if (!m) throw new LedgerError(`Unknown ledger account ${code}`, 'BAD_ACCOUNT');
    owner = m[1];
    // User balances are liabilities of Boo to the user; must never go negative.
    def = { kind: 'liability', normal: 'CREDIT', nonNeg: 1 };
  }
  await tx.run(
    `INSERT INTO ledger_accounts (id, code, owner_user_id, kind, normal_side, non_negative, balance_kobo, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?) ON CONFLICT (code) DO NOTHING`,
    crypto.randomUUID(), code, owner, def.kind, def.normal, def.nonNeg, nowIso()
  );
  acct = await tx.get('SELECT * FROM ledger_accounts WHERE code = ?', code);
  return acct;
}

/**
 * Post a balanced transaction. Idempotent on `reference`: a repeat returns { duplicate: true }
 * and writes nothing, so webhook retries cannot double-credit.
 * entries: [{ account: <code>, direction: 'DEBIT'|'CREDIT', amountKobo }]
 */
export async function postTransaction(tx, { reference, type, description, entries, actorId = null, actorReason = null, relatedType = null, relatedId = null }) {
  if (!reference) throw new LedgerError('reference required', 'NO_REFERENCE');
  if (!Array.isArray(entries) || entries.length < 2) throw new LedgerError('at least two entries required', 'BAD_ENTRIES');

  let debit = 0;
  let credit = 0;
  for (const e of entries) {
    assertKobo(e.amountKobo, 'entry amount');
    if (e.direction !== 'DEBIT' && e.direction !== 'CREDIT') throw new LedgerError('bad direction', 'BAD_DIRECTION');
    if (e.direction === 'DEBIT') debit += e.amountKobo;
    else credit += e.amountKobo;
  }
  if (debit !== credit) throw new LedgerError(`unbalanced transaction (debit ${debit} != credit ${credit})`, 'UNBALANCED');

  const txId = crypto.randomUUID();
  const created = nowIso();
  const ins = await tx.run(
    `INSERT INTO ledger_transactions (id, reference, type, description, actor_id, actor_reason, related_type, related_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (reference) DO NOTHING`,
    txId, reference, type, description, actorId, actorReason, relatedType, relatedId, created
  );
  if (!ins?.changes) {
    const existing = await tx.get('SELECT id FROM ledger_transactions WHERE reference = ?', reference);
    return { duplicate: true, transactionId: existing?.id };
  }

  for (const e of entries) {
    const acct = await ensureAccount(tx, e.account);
    await tx.run(
      `INSERT INTO ledger_entries (id, transaction_id, account_id, direction, amount_kobo, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
      crypto.randomUUID(), txId, acct.id, e.direction, e.amountKobo, created
    );
    const delta = e.direction === acct.normal_side ? e.amountKobo : -e.amountKobo;
    // Atomic guard: the UPDATE only applies if the balance would stay >= 0.
    const upd = acct.non_negative
      ? await tx.run('UPDATE ledger_accounts SET balance_kobo = balance_kobo + ? WHERE id = ? AND balance_kobo + ? >= 0', delta, acct.id, delta)
      : await tx.run('UPDATE ledger_accounts SET balance_kobo = balance_kobo + ? WHERE id = ?', delta, acct.id);
    if (!upd?.changes) throw new LedgerError('Insufficient funds', 'INSUFFICIENT_FUNDS');
  }
  return { duplicate: false, transactionId: txId };
}

async function syncWalletCache(tx, userId) {
  // Legacy `wallets` row is now a read-only projection of the ledger (whole naira).
  const b = await getBalances(tx, userId);
  const now = nowIso();
  await tx.run(`INSERT INTO wallets (user_id, updated_at) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING`, userId, now);
  await tx.run(
    'UPDATE wallets SET available_balance_ngn = ?, pending_balance_ngn = ?, updated_at = ? WHERE user_id = ?',
    Math.floor(b.availableKobo / 100), Math.floor(b.pendingKobo / 100), now, userId
  );
}

/** Verified Paystack payment received → user's Available balance. */
export async function creditDeposit(tx, { userId, amountKobo, reference }) {
  assertKobo(amountKobo);
  const r = await postTransaction(tx, {
    reference: `${reference}:deposit`,
    type: 'DEPOSIT',
    description: 'Wallet top-up via Paystack',
    relatedType: 'payment',
    relatedId: reference,
    entries: [
      { account: SYSTEM.PAYSTACK_CLEARING, direction: 'DEBIT', amountKobo },
      { account: userAccountCode(userId, 'available'), direction: 'CREDIT', amountKobo },
    ],
  });
  if (!r.duplicate) await syncWalletCache(tx, userId);
  return r;
}

/** Move funds Available → Reserved for a withdrawal. Fails atomically if funds are insufficient. */
export async function reserveWithdrawal(tx, { userId, amountKobo, reference }) {
  assertKobo(amountKobo);
  const r = await postTransaction(tx, {
    reference: `${reference}:reserve`,
    type: 'WITHDRAWAL_RESERVE',
    description: 'Withdrawal reserved',
    relatedType: 'withdrawal',
    relatedId: reference,
    entries: [
      { account: userAccountCode(userId, 'available'), direction: 'DEBIT', amountKobo },
      { account: userAccountCode(userId, 'reserved'), direction: 'CREDIT', amountKobo },
    ],
  });
  if (!r.duplicate) await syncWalletCache(tx, userId);
  return r;
}

/** Withdrawal failed/reversed before payout: Reserved → Available. */
export async function releaseWithdrawal(tx, { userId, amountKobo, reference }) {
  assertKobo(amountKobo);
  const r = await postTransaction(tx, {
    reference: `${reference}:release`,
    type: 'WITHDRAWAL_RELEASE',
    description: 'Withdrawal released back to available',
    relatedType: 'withdrawal',
    relatedId: reference,
    entries: [
      { account: userAccountCode(userId, 'reserved'), direction: 'DEBIT', amountKobo },
      { account: userAccountCode(userId, 'available'), direction: 'CREDIT', amountKobo },
    ],
  });
  if (!r.duplicate) await syncWalletCache(tx, userId);
  return r;
}

/** Paystack confirmed the transfer: Reserved liability is extinguished; cash leaves Paystack. */
export async function settleWithdrawal(tx, { userId, amountKobo, reference }) {
  assertKobo(amountKobo);
  const r = await postTransaction(tx, {
    reference: `${reference}:settle`,
    type: 'WITHDRAWAL_SETTLE',
    description: 'Withdrawal paid out',
    relatedType: 'withdrawal',
    relatedId: reference,
    entries: [
      { account: userAccountCode(userId, 'reserved'), direction: 'DEBIT', amountKobo },
      { account: SYSTEM.PAYSTACK_CLEARING, direction: 'CREDIT', amountKobo },
    ],
  });
  if (!r.duplicate) await syncWalletCache(tx, userId);
  return r;
}

/** Separate balances, straight from the ledger entries (not the cache). */
export async function getBalances(dbOrTx, userId) {
  const rows = await dbOrTx.all(
    `SELECT a.code AS code,
            COALESCE(SUM(CASE WHEN e.direction = 'CREDIT' THEN e.amount_kobo ELSE -e.amount_kobo END), 0) AS net
       FROM ledger_accounts a
       LEFT JOIN ledger_entries e ON e.account_id = a.id
      WHERE a.owner_user_id = ?
      GROUP BY a.code`,
    userId
  );
  const by = {};
  for (const r of rows) by[String(r.code).split(':')[2]] = Number(r.net);
  return {
    availableKobo: by.available || 0,
    reservedKobo: by.reserved || 0,
    pendingKobo: by.pending || 0,
    verifiedKobo: by.verified || 0,
  };
}

/** Recompute from entries: every transaction balances, and cached balances match. */
export async function verifyLedgerIntegrity(db) {
  const unbalanced = await db.all(
    `SELECT transaction_id,
            SUM(CASE WHEN direction = 'DEBIT' THEN amount_kobo ELSE 0 END) AS d,
            SUM(CASE WHEN direction = 'CREDIT' THEN amount_kobo ELSE 0 END) AS c
       FROM ledger_entries GROUP BY transaction_id
     HAVING SUM(CASE WHEN direction = 'DEBIT' THEN amount_kobo ELSE 0 END)
         <> SUM(CASE WHEN direction = 'CREDIT' THEN amount_kobo ELSE 0 END)`
  );
  const accounts = await db.all(
    `SELECT a.code, a.normal_side, a.balance_kobo,
            COALESCE(SUM(CASE WHEN e.direction = a.normal_side THEN e.amount_kobo ELSE -e.amount_kobo END), 0) AS computed
       FROM ledger_accounts a LEFT JOIN ledger_entries e ON e.account_id = a.id
      GROUP BY a.id, a.code, a.normal_side, a.balance_kobo`
  );
  const drift = accounts.filter((a) => Number(a.balance_kobo) !== Number(a.computed)).map((a) => a.code);
  const negatives = accounts.filter((a) => a.code.startsWith('user:') && Number(a.computed) < 0).map((a) => a.code);
  return { ok: unbalanced.length === 0 && drift.length === 0 && negatives.length === 0, unbalanced, drift, negatives };
}
