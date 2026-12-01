-- Account erasure follow-up work (GDPR Art. 17 / CCPA right to delete).
--
-- When a user deletes their account, every D1 row about them is deleted at
-- once (users → ON DELETE CASCADE). Work on other systems that can fail —
-- erasing the seat in tamma-brain (gateway + Lite Durable Object) and
-- deleting the Stripe customer — is queued here and retried by the hourly
-- cron until it succeeds. Rows hold only opaque ids, never an email or name,
-- and are deleted as soon as the work is done.
CREATE TABLE erasure_jobs (
  id                 TEXT PRIMARY KEY,
  tenant_id          TEXT NOT NULL,          -- accounts.id (brain tenant)
  seat_id            TEXT NOT NULL,          -- users.id (brain seat)
  device_ids         TEXT NOT NULL DEFAULT '[]', -- JSON array of device ids to revoke
  stripe_customer_id TEXT,
  brain_done         INTEGER NOT NULL DEFAULT 0 CHECK (brain_done IN (0, 1)),
  stripe_done        INTEGER NOT NULL DEFAULT 0 CHECK (stripe_done IN (0, 1)),
  attempts           INTEGER NOT NULL DEFAULT 0,
  last_error         TEXT,
  created_at         INTEGER NOT NULL,
  updated_at         INTEGER NOT NULL
);
