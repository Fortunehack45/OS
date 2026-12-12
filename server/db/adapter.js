import pg from 'pg';

const { Pool } = pg;

const BOO_TABLES = [
  'app_settings_history',
  'app_settings',
  'ledger_accounts',
  'ledger_transactions',
  'ledger_entries',
  'payment_events',
  'accredited_labs',
  'ai_agents',
  'ai_invocation_logs',
  'appointments',
  'collab_invites',
  'comment_bookmarks',
  'comment_likes',
  'communities',
  'community_members',
  'control_audit_logs',
  'control_config_revisions',
  'control_configs',
  'control_experiments',
  'control_scheduled_releases',
  'custom_emojis',
  'developer_apps',
  'dm_thread_settings',
  'escrow_payments',
  'comment_poll_votes',
  'comment_polls',
  'feature_flags',
  'follows',
  'group_chat_members',
  'group_chat_message_reads',
  'group_chat_messages',
  'group_chats',
  'health_passes',
  'kyc_submissions',
  'location_pings',
  'message_reactions',
  'messages',
  'notification_logs',
  'notifications',
  'oauth_authorization_codes',
  'oauth_tokens',
  'organization_affiliations',
  'password_reset_tokens',
  'poll_votes',
  'polls',
  'post_bookmarks',
  'post_comments',
  'post_drafts',
  'post_hashtags',
  'post_likes',
  'post_notification_prefs',
  'post_performance_stats',
  'post_tags',
  'post_telemetry_events',
  'post_views',
  'posts',
  'security_events',
  'sos_alerts',
  'subscriptions',
  'trusted_contacts',
  'ui_screen_revisions',
  'ui_screens',
  'user_blocks',
  'user_feed_feedback',
  'user_interest_profiles',
  'user_muted_creators',
  'user_reports',
  'user_segments',
  'user_sessions',
  'username_history',
  'users',
  'wallet_idempotency_keys',
  'wallet_transactions',
  'wallets',
];

const BOO_TABLE_REGEX = new RegExp(
  `\\b(FROM|JOIN|INTO|UPDATE|TABLE)\\s+(?!boo\\.)(${BOO_TABLES.join('|')})\\b`,
  'gi'
);

/**
 * Explicitly qualify all Boo tables with `boo.` so queries work reliably
 * even on PgBouncer transaction pooling (port 6543) where `SET search_path`
 * is not persisted across pooled server connections.
 */
export function qualifyBooSchema(sql) {
  return sql.replace(BOO_TABLE_REGEX, '$1 boo.$2');
}

/**
 * Convert SQLite `?` placeholders to Postgres `$1, $2, ...`
 */
function toPgPlaceholders(sql) {
  let idx = 0;
  return sql.replace(/\?/g, () => `$${++idx}`);
}

export function createPostgresAdapter(rawConnectionString) {
  const isServerless = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
  const maxConns = Number(process.env.PG_POOL_MAX || (isServerless ? 6 : 12));

  let connectionString = String(rawConnectionString || '');
  if (isServerless && /\.pooler\.supabase\.com:5432\b/i.test(connectionString)) {
    try {
      const u = new URL(connectionString);
      u.port = '6543';
      u.searchParams.delete('options');
      connectionString = u.toString();
    } catch {
      connectionString = connectionString.replace(':5432/', ':6543/');
    }
  }

  // pg treats sslmode in the URL as verify-full and overrides the ssl option below,
  // which breaks on self-signed certs. Strip it so the explicit ssl config applies.
  try {
    const u = new URL(connectionString);
    for (const k of ['sslmode', 'uselibpqcompat', 'sslrootcert', 'sslcert', 'sslkey']) u.searchParams.delete(k);
    connectionString = u.toString();
  } catch {
    connectionString = connectionString.replace(/([?&])sslmode=[^&]*&?/, '$1').replace(/[?&]$/, '');
  }

  // Reuse a single pool per Node process to avoid leaking connections across module reloads
  const poolKey = '__booPgPool';
  let pool = globalThis[poolKey];
  if (!pool) {
    pool = new Pool({
      connectionString,
      ssl: connectionString.includes('localhost') || connectionString.includes('127.0.0.1')
        ? false
        : { rejectUnauthorized: false },
      max: maxConns,
      min: 0,
      idleTimeoutMillis: isServerless ? 10000 : 20000,
      connectionTimeoutMillis: 12000,
      allowExitOnIdle: true,
    });
    pool.on('error', () => {
      // Prevent unhandled 'error' events on idle clients from crashing the process
    });
    globalThis[poolKey] = pool;
  }

  async function runQuery(sql, params = []) {
    const pgSql = toPgPlaceholders(qualifyBooSchema(sql));
    let lastErr;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        return await pool.query(pgSql, params);
      } catch (err) {
        lastErr = err;
        const msg = String(err?.message || '');
        const code = String(err?.code || '');
        const isTransient =
          code === '53300' ||
          code === 'XX000' ||
          code === 'ECONNRESET' ||
          code === 'ETIMEDOUT' ||
          msg.includes('EMAXCONN') ||
          msg.includes('max client connections') ||
          msg.includes('max clients reached') ||
          msg.includes('too many clients') ||
          msg.includes('timeout exceeded') ||
          msg.includes('Connection terminated');
        if (!isTransient || attempt === 2) throw err;
        await new Promise((r) => setTimeout(r, 150 * (attempt + 1) + Math.floor(Math.random() * 100)));
      }
    }
    throw lastErr;
  }

  return {
    dialect: 'postgres',
    pool,
    async get(sql, ...params) {
      const res = await runQuery(sql, params);
      return res.rows[0];
    },
    async all(sql, ...params) {
      const res = await runQuery(sql, params);
      return res.rows;
    },
    async run(sql, ...params) {
      const res = await runQuery(sql, params);
      return { changes: res.rowCount ?? 0 };
    },
    async exec(sql) {
      await pool.query(qualifyBooSchema(sql));
    },
    async transaction(fn) {
      const client = await pool.connect();
      const tx = {
        dialect: 'postgres',
        pool,
        async get(sql, ...params) {
          const res = await client.query(toPgPlaceholders(qualifyBooSchema(sql)), params);
          return res.rows[0];
        },
        async all(sql, ...params) {
          const res = await client.query(toPgPlaceholders(qualifyBooSchema(sql)), params);
          return res.rows;
        },
        async run(sql, ...params) {
          const res = await client.query(toPgPlaceholders(qualifyBooSchema(sql)), params);
          return { changes: res.rowCount ?? 0 };
        },
        async exec(sql) {
          await client.query(qualifyBooSchema(sql));
        },
      };
      try {
        await client.query('BEGIN');
        const result = await fn(tx);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // ignore rollback error
        }
        throw err;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
}

export function wrapSqlite(sqliteDb) {
  let txQueue = Promise.resolve();
  const base = {
    dialect: 'sqlite',
    raw: sqliteDb,
    async get(sql, ...params) {
      return sqliteDb.prepare(sql).get(...params);
    },
    async all(sql, ...params) {
      return sqliteDb.prepare(sql).all(...params);
    },
    async run(sql, ...params) {
      return sqliteDb.prepare(sql).run(...params);
    },
    async exec(sql) {
      sqliteDb.exec(sql);
    },
    async transaction(fn) {
      let releaseNext;
      const prev = txQueue;
      txQueue = new Promise((resolve) => {
        releaseNext = resolve;
      });
      await prev;
      try {
        sqliteDb.exec('BEGIN IMMEDIATE');
        try {
          const result = await fn(base);
          sqliteDb.exec('COMMIT');
          return result;
        } catch (err) {
          try {
            sqliteDb.exec('ROLLBACK');
          } catch {
            // ignore rollback error
          }
          throw err;
        }
      } finally {
        releaseNext();
      }
    },
    async close() {
      sqliteDb.close();
    },
  };
  return base;
}
