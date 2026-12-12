-- 001_ledger_hardening (Postgres / Supabase, schema "boo")
-- Prereq: tables from schema.sql section 20 exist (the app creates them on boot with IF NOT EXISTS).
-- Non-destructive: adds triggers + RLS only. Rollback at the bottom.

-- 1. Ledger history is append-only: no UPDATE/DELETE on transactions or entries.
CREATE OR REPLACE FUNCTION boo.ledger_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ledger records are immutable (%). Post a compensating transaction instead.', TG_TABLE_NAME;
END $$;

DROP TRIGGER IF EXISTS trg_ledger_entries_immutable ON boo.ledger_entries;
CREATE TRIGGER trg_ledger_entries_immutable
  BEFORE UPDATE OR DELETE ON boo.ledger_entries
  FOR EACH ROW EXECUTE FUNCTION boo.ledger_immutable();

DROP TRIGGER IF EXISTS trg_ledger_transactions_immutable ON boo.ledger_transactions;
CREATE TRIGGER trg_ledger_transactions_immutable
  BEFORE UPDATE OR DELETE ON boo.ledger_transactions
  FOR EACH ROW EXECUTE FUNCTION boo.ledger_immutable();

DROP TRIGGER IF EXISTS trg_ledger_entries_truncate ON boo.ledger_entries;
CREATE TRIGGER trg_ledger_entries_truncate
  BEFORE TRUNCATE ON boo.ledger_entries
  FOR EACH STATEMENT EXECUTE FUNCTION boo.ledger_immutable();

-- 2. Every transaction must balance at COMMIT (deferred constraint trigger).
CREATE OR REPLACE FUNCTION boo.ledger_assert_balanced() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE d bigint; c bigint;
BEGIN
  SELECT COALESCE(SUM(amount_kobo) FILTER (WHERE direction = 'DEBIT'), 0),
         COALESCE(SUM(amount_kobo) FILTER (WHERE direction = 'CREDIT'), 0)
    INTO d, c FROM boo.ledger_entries WHERE transaction_id = NEW.transaction_id;
  IF d <> c THEN
    RAISE EXCEPTION 'unbalanced ledger transaction % (debit %, credit %)', NEW.transaction_id, d, c;
  END IF;
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS trg_ledger_entries_balanced ON boo.ledger_entries;
CREATE CONSTRAINT TRIGGER trg_ledger_entries_balanced
  AFTER INSERT ON boo.ledger_entries
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION boo.ledger_assert_balanced();

-- 3. Row-level security: enabled with NO policies => the public API roles (anon/authenticated)
--    cannot read or write. The Boo backend connects with a privileged role and is unaffected.
ALTER TABLE boo.ledger_accounts      ENABLE ROW LEVEL SECURITY;
ALTER TABLE boo.ledger_transactions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE boo.ledger_entries       ENABLE ROW LEVEL SECURITY;
ALTER TABLE boo.app_settings         ENABLE ROW LEVEL SECURITY;
ALTER TABLE boo.app_settings_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE boo.payment_events       ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON boo.ledger_accounts, boo.ledger_transactions, boo.ledger_entries,
              boo.app_settings, boo.app_settings_history, boo.payment_events
  FROM anon, authenticated;

-- ROLLBACK (manual):
--   DROP TRIGGER trg_ledger_entries_immutable ON boo.ledger_entries; (and the other triggers above)
--   DROP FUNCTION boo.ledger_immutable(); DROP FUNCTION boo.ledger_assert_balanced();
--   ALTER TABLE ... DISABLE ROW LEVEL SECURITY;
