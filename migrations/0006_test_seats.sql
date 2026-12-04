-- Test seats: seats the platform owner makes for benchmarks. Contract:
-- docs/TEST-SEATS.md.
--
-- A test seat is an ordinary user + account (so every seat check works the
-- same way) with no sign-in method behind it: no GitHub or Google identity,
-- no usable email (the address is a random `@test-seat.invalid` one), and no
-- browser session can ever load for it. It signs in only with a one-time
-- enrollment code bound to one device key.
--
-- These tables only add test-seat fields next to the account tables; they
-- change none of them.
CREATE TABLE test_seats (
  account_id  TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  user_id     TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  label       TEXT NOT NULL,                         -- the owner's name for it, e.g. "bench setup 2"
  -- The only source of the seat's entitlement. Stripe and the beta program
  -- never change it: 'paid' = pro + Tamma AI, 'free' = free, no Tamma AI.
  plan        TEXT NOT NULL CHECK (plan IN ('free', 'paid')),
  created_by  TEXT NOT NULL,                         -- users.id of the platform admin
  revoked_at  INTEGER,                               -- set once; a revoked test seat never comes back
  revoked_by  TEXT,
  created_at  INTEGER NOT NULL
);

-- One-time enrollment codes. Only SHA-256(code) is stored; the code is shown
-- to the owner once. Short-lived and single use.
CREATE TABLE test_seat_enrollment_codes (
  code_hash   TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL REFERENCES test_seats(account_id) ON DELETE CASCADE,
  created_by  TEXT NOT NULL,
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER,
  created_at  INTEGER NOT NULL
);
CREATE INDEX test_seat_enrollment_codes_account_idx ON test_seat_enrollment_codes(account_id);
CREATE INDEX test_seat_enrollment_codes_expires_idx ON test_seat_enrollment_codes(expires_at);

-- What happened to each test seat. Ids and closed codes only: never an
-- email, a code, a key or a token. No foreign key, so the trail outlives a
-- revocation.
CREATE TABLE test_seat_events (
  id             TEXT PRIMARY KEY,
  account_id     TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('created', 'plan_set', 'code_issued', 'enrolled', 'enroll_refused', 'revoked')),
  actor_user_id  TEXT,                               -- the admin, for owner actions
  device_id      TEXT,                               -- for enrolment
  detail         TEXT,                               -- closed code: a plan, or a refusal reason
  created_at     INTEGER NOT NULL
);
CREATE INDEX test_seat_events_account_idx ON test_seat_events(account_id, created_at);
