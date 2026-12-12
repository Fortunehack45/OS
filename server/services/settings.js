import crypto from 'node:crypto';

/** Single source of truth for defaults; the frontend must read these via the API, never hardcode. */
export const SETTING_DEFAULTS = {
  premium_price_kobo: 300000, // ₦3,000 / month
  min_withdrawal_kobo: 1000000, // ₦10,000
};

const validators = {
  premium_price_kobo: (v) => Number.isSafeInteger(v) && v >= 10000 && v <= 100000000,
  min_withdrawal_kobo: (v) => Number.isSafeInteger(v) && v >= 100000 && v <= 1000000000,
};

export async function getSetting(db, key) {
  if (!(key in SETTING_DEFAULTS)) throw new Error(`Unknown setting ${key}`);
  const row = await db.get('SELECT value FROM app_settings WHERE key = ?', key);
  if (!row) return SETTING_DEFAULTS[key];
  try {
    return JSON.parse(row.value);
  } catch {
    return SETTING_DEFAULTS[key];
  }
}

export async function getAllSettings(db) {
  const out = {};
  for (const k of Object.keys(SETTING_DEFAULTS)) out[k] = await getSetting(db, k);
  return out;
}

export async function setSetting(db, key, value, { actorId, reason }) {
  if (!validators[key]) throw new Error(`Unknown setting ${key}`);
  if (!validators[key](value)) throw new Error(`Invalid value for ${key}`);
  if (!reason || String(reason).trim().length < 3) throw new Error('A reason is required');
  await db.transaction(async (tx) => {
    const old = await tx.get('SELECT value FROM app_settings WHERE key = ?', key);
    const now = new Date().toISOString();
    await tx.run(
      `INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      key, JSON.stringify(value), actorId, now
    );
    await tx.run(
      `INSERT INTO app_settings_history (id, key, old_value, new_value, changed_by, reason, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      crypto.randomUUID(), key, old?.value ?? JSON.stringify(SETTING_DEFAULTS[key]), JSON.stringify(value), actorId, String(reason).trim(), now
    );
  });
}
