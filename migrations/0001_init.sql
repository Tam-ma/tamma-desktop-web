-- Tamma Desktop Web — initial schema (Cloudflare D1 / SQLite).
--
-- All timestamps are INTEGER milliseconds since the Unix epoch.
-- No raw secret is ever stored: sessions, magic links, OAuth states, device
-- codes and refresh tokens are persisted only as hashes.

CREATE TABLE users (
  id                TEXT PRIMARY KEY,
  email             TEXT NOT NULL UNIQUE,
  email_verified_at INTEGER,
  display_name      TEXT,
  avatar_url        TEXT,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL
);

CREATE TABLE accounts (
  id                     TEXT PRIMARY KEY,
  owner_user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  seat_tier              TEXT NOT NULL DEFAULT 'free'
                           CHECK (seat_tier IN ('free', 'pro', 'team', 'enterprise')),
  tamma_ai_enabled       INTEGER NOT NULL DEFAULT 0 CHECK (tamma_ai_enabled IN (0, 1)),
  stripe_customer_id     TEXT UNIQUE,
  stripe_subscription_id TEXT,
  subscription_status    TEXT,
  current_period_end     INTEGER,
  -- `created` (seconds) of the newest Stripe event applied; older events are ignored.
  last_stripe_event_at   INTEGER,
  created_at             INTEGER NOT NULL,
  updated_at             INTEGER NOT NULL
);
CREATE UNIQUE INDEX accounts_owner_idx ON accounts(owner_user_id);

CREATE TABLE oauth_identities (
  provider         TEXT NOT NULL CHECK (provider IN ('github', 'google')),
  provider_user_id TEXT NOT NULL,
  user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email            TEXT,
  created_at       INTEGER NOT NULL,
  PRIMARY KEY (provider, provider_user_id)
);
CREATE INDEX oauth_identities_user_idx ON oauth_identities(user_id);

CREATE TABLE sessions (
  id_hash    TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX sessions_expires_idx ON sessions(expires_at);

CREATE TABLE magic_links (
  token_hash  TEXT PRIMARY KEY,
  email       TEXT NOT NULL,
  redirect_to TEXT,
  expires_at  INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at  INTEGER NOT NULL
);
CREATE INDEX magic_links_email_idx ON magic_links(email, created_at);

CREATE TABLE oauth_states (
  state_hash    TEXT PRIMARY KEY,
  provider      TEXT NOT NULL CHECK (provider IN ('github', 'google')),
  code_verifier TEXT NOT NULL,
  redirect_to   TEXT,
  expires_at    INTEGER NOT NULL
);

CREATE TABLE device_auth_requests (
  device_code_hash    TEXT PRIMARY KEY,
  user_code           TEXT NOT NULL UNIQUE,
  device_id           TEXT NOT NULL,
  key_thumbprint      TEXT NOT NULL,
  label               TEXT,
  status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  approved_user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,
  approved_account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
  last_polled_at      INTEGER,
  expires_at          INTEGER NOT NULL,
  created_at          INTEGER NOT NULL
);
CREATE INDEX device_auth_requests_expires_idx ON device_auth_requests(expires_at);

CREATE TABLE desktop_devices (
  id                 TEXT PRIMARY KEY,
  user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id         TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id          TEXT NOT NULL,
  key_thumbprint     TEXT NOT NULL,
  label              TEXT,
  refresh_family_id  TEXT NOT NULL UNIQUE,
  refresh_token_hash TEXT,
  refresh_expires_at INTEGER,
  revoked_at         INTEGER,
  last_seen_at       INTEGER,
  created_at         INTEGER NOT NULL,
  UNIQUE (account_id, device_id)
);
CREATE INDEX desktop_devices_user_idx ON desktop_devices(user_id);

CREATE TABLE stripe_events (
  event_id     TEXT PRIMARY KEY,
  event_type   TEXT NOT NULL,
  processed_at INTEGER NOT NULL
);
