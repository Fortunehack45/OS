import test from 'node:test';
import assert from 'node:assert/strict';
import { createDatabase } from '../db/database.js';
import * as ledger from '../services/ledger.js';
import { getSetting, setSetting, getAllSettings } from '../services/settings.js';

let db;
const mkUser = async (id) => {
  const now = new Date().toISOString();
  await db.run(
    `INSERT INTO users (id, email, password_hash, role, display_alias, username, dob, created_at) VALUES (?, ?, 'x', 'client', ?, ?, '1990-01-01', ?)`,
    id, `${id}@t.test`, id, id, now
  );
};

test.before(async () => {
  db = createDatabase(':memory:');
  await mkUser('u1');
  await mkUser('u2');
});

const deposit = (userId, kobo, ref) => db.transaction((tx) => ledger.creditDeposit(tx, { userId, amountKobo: kobo, reference: ref }));

test('deposit credits Available once; duplicate reference is a no-op', async () => {
  await deposit('u1', 2_500_000, 'DEP-1');
  const dup = await deposit('u1', 2_500_000, 'DEP-1');
  assert.equal(dup.duplicate, true);
  const b = await ledger.getBalances(db, 'u1');
  assert.equal(b.availableKobo, 2_500_000);
  const w = await db.get('SELECT available_balance_ngn FROM wallets WHERE user_id = ?', 'u1');
  assert.equal(Number(w.available_balance_ngn), 25000);
});

test('unbalanced and non-integer postings are rejected', async () => {
  await assert.rejects(
    db.transaction((tx) => ledger.postTransaction(tx, {
      reference: 'BAD-1', type: 'X', description: 'x',
      entries: [
        { account: ledger.SYSTEM.PAYSTACK_CLEARING, direction: 'DEBIT', amountKobo: 100 },
        { account: 'user:u1:available', direction: 'CREDIT', amountKobo: 99 },
      ],
    })),
    /unbalanced/
  );
  await assert.rejects(
    db.transaction((tx) => ledger.creditDeposit(tx, { userId: 'u1', amountKobo: 10.5, reference: 'BAD-2' })),
    /positive integer/
  );
});

test('reserve → settle moves funds Available → Reserved → paid out', async () => {
  await db.transaction((tx) => ledger.reserveWithdrawal(tx, { userId: 'u1', amountKobo: 1_000_000, reference: 'W-1' }));
  let b = await ledger.getBalances(db, 'u1');
  assert.deepEqual([b.availableKobo, b.reservedKobo], [1_500_000, 1_000_000]);
  await db.transaction((tx) => ledger.settleWithdrawal(tx, { userId: 'u1', amountKobo: 1_000_000, reference: 'W-1' }));
  b = await ledger.getBalances(db, 'u1');
  assert.deepEqual([b.availableKobo, b.reservedKobo], [1_500_000, 0]);
});

test('failed withdrawal releases the reservation exactly once', async () => {
  await db.transaction((tx) => ledger.reserveWithdrawal(tx, { userId: 'u1', amountKobo: 500_000, reference: 'W-2' }));
  await db.transaction((tx) => ledger.releaseWithdrawal(tx, { userId: 'u1', amountKobo: 500_000, reference: 'W-2' }));
  const again = await db.transaction((tx) => ledger.releaseWithdrawal(tx, { userId: 'u1', amountKobo: 500_000, reference: 'W-2' }));
  assert.equal(again.duplicate, true);
  const b = await ledger.getBalances(db, 'u1');
  assert.deepEqual([b.availableKobo, b.reservedKobo], [1_500_000, 0]);
});

test('overspend is rejected and rolls back completely (no negative balance)', async () => {
  await assert.rejects(
    db.transaction((tx) => ledger.reserveWithdrawal(tx, { userId: 'u2', amountKobo: 100, reference: 'W-3' })),
    (e) => e.code === 'INSUFFICIENT_FUNDS'
  );
  const rows = await db.get(`SELECT COUNT(*) c FROM ledger_transactions WHERE reference = 'W-3:reserve'`);
  assert.equal(Number(rows.c), 0);
});

test('concurrent reservations cannot overspend', async () => {
  await deposit('u2', 1_000_000, 'DEP-2');
  const results = await Promise.allSettled(
    Array.from({ length: 5 }, (_, i) =>
      db.transaction((tx) => ledger.reserveWithdrawal(tx, { userId: 'u2', amountKobo: 400_000, reference: `C-${i}` }))
    )
  );
  const ok = results.filter((r) => r.status === 'fulfilled').length;
  assert.equal(ok, 2); // 2 × 400k fit in 1,000k; the rest must fail
  const b = await ledger.getBalances(db, 'u2');
  assert.equal(b.availableKobo + b.reservedKobo, 1_000_000);
  assert.ok(b.availableKobo >= 0);
});

test('ledger integrity: all transactions balanced, caches match entries', async () => {
  const r = await ledger.verifyLedgerIntegrity(db);
  assert.deepEqual(r, { ok: true, unbalanced: [], drift: [], negatives: [] });
});

test('settings: defaults ₦3,000 premium and ₦10,000 min withdrawal; changes are audited and validated', async () => {
  assert.equal(await getSetting(db, 'premium_price_kobo'), 300000);
  assert.equal(await getSetting(db, 'min_withdrawal_kobo'), 1000000);
  await assert.rejects(setSetting(db, 'min_withdrawal_kobo', 5, { actorId: 'u1', reason: 'bad' }), /Invalid/);
  await assert.rejects(setSetting(db, 'min_withdrawal_kobo', 2000000, { actorId: 'u1', reason: '' }), /reason/);
  await setSetting(db, 'min_withdrawal_kobo', 2000000, { actorId: 'u1', reason: 'raise threshold' });
  assert.equal((await getAllSettings(db)).min_withdrawal_kobo, 2000000);
  const h = await db.get(`SELECT COUNT(*) c FROM app_settings_history WHERE key = 'min_withdrawal_kobo'`);
  assert.equal(Number(h.c), 1);
});
