-- Action levels v2: per-account overrides, MCP tool labels and tutorial
-- completion, synced to every Tamma Desktop device. Contract:
-- docs/ACTION-LEVELS.md.
--
-- One document per account (`tamma.action-overrides/1`). The server is the
-- source of truth; `revision` goes up by one on every accepted change and a
-- write must name the revision it was made against.
CREATE TABLE action_level_docs (
  account_id      TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  revision        INTEGER NOT NULL DEFAULT 0,
  matrix_version  INTEGER NOT NULL DEFAULT 0,
  overrides_json  TEXT NOT NULL DEFAULT '[]',   -- [[override]] entries
  mcp_labels_json TEXT NOT NULL DEFAULT '[]',   -- [[mcp_label]] entries
  tutorial_json   TEXT,                         -- null until the tutorial is finished
  -- Random per write; lets the audit rows of one batch insert only if that
  -- batch's conditional UPDATE won the revision race.
  write_id        TEXT,
  updated_at      INTEGER NOT NULL,
  updated_by      TEXT,                         -- users.id of the person who wrote last
  updated_on      TEXT CHECK (updated_on IS NULL OR updated_on IN ('web', 'desktop'))
);

-- One row per accepted change to one entry (audit trail). Holds no free text
-- from the user beyond ids and levels.
CREATE TABLE action_level_events (
  id          TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  user_id     TEXT NOT NULL,
  revision    INTEGER NOT NULL,                 -- the revision this change produced
  kind        TEXT NOT NULL CHECK (kind IN ('override', 'mcp_label', 'tutorial')),
  subject     TEXT NOT NULL,                    -- action id, JSON ["server","tool","pin"], or "tutorial"
  old_value   TEXT,                             -- previous level / label / tutorial version; null = none
  new_value   TEXT,                             -- new level / label / tutorial version; null = removed
  set_on      TEXT NOT NULL CHECK (set_on IN ('web', 'desktop')),
  device_id   TEXT,                             -- desktop device that wrote it, if any
  fresh_auth  INTEGER NOT NULL DEFAULT 0 CHECK (fresh_auth IN (0, 1)),
  created_at  INTEGER NOT NULL
);
CREATE INDEX action_level_events_account_idx ON action_level_events(account_id, created_at);

-- A change proposed by a Desktop device that loosens anything. It applies only
-- after the signed-in person clicks Confirm on the web page at `ref`. The
-- device then presents the confirmation token with its write. Both secrets are
-- stored only as SHA-256 hashes.
CREATE TABLE action_level_confirmations (
  token_hash      TEXT PRIMARY KEY,             -- sha256(confirmation token); the device holds the token
  ref_hash        TEXT NOT NULL UNIQUE,         -- sha256(ref) from the browser URL
  account_id      TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  user_id         TEXT NOT NULL,
  device_id       TEXT NOT NULL,
  key_thumbprint  TEXT NOT NULL,
  base_revision   INTEGER NOT NULL,
  fingerprint     TEXT NOT NULL,                -- hash of the exact proposed change
  proposed_json   TEXT NOT NULL,                -- the proposed document, for the confirm page
  needs_fresh     INTEGER NOT NULL CHECK (needs_fresh IN (0, 1)),
  status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'denied', 'used')),
  approved_at     INTEGER,
  fresh_auth_at   INTEGER,                      -- sign-in time of the browser session that approved
  expires_at      INTEGER NOT NULL,
  created_at      INTEGER NOT NULL
);
CREATE INDEX action_level_confirmations_expires_idx ON action_level_confirmations(expires_at);

-- Single-use device proofs (`jti`) seen on writes, kept until they expire.
CREATE TABLE device_proof_jtis (
  jti        TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX device_proof_jtis_expires_idx ON device_proof_jtis(expires_at);
