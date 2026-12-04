-- Account events from the OpenID Connect sign-in service (RFC 8935 SETs and
-- back-channel logout). 0006 belongs to the test-seat change.
--
-- disabled_at: the service disabled (suspended or deleted) this identity.
--   While set, signing in with it, the Desktop exchange and Tamma device
--   refresh for its user are refused. account-enabled clears it.
-- events_seq: the `seq` of the newest event applied to this identity; an
--   older event is ignored (the service may redeliver).
ALTER TABLE login_methods ADD COLUMN disabled_at INTEGER;
ALTER TABLE login_methods ADD COLUMN events_seq INTEGER;
CREATE INDEX login_methods_disabled_idx ON login_methods(user_id) WHERE disabled_at IS NOT NULL;

-- What a queued tamma-brain job does. 1: revoke the devices, then erase the
-- seat (account deletion, account-purged). 0: revoke the devices only (a
-- suspension or a sign-out at the sign-in service): the seat and its data
-- stay, so a retry can never erase a seat nobody asked to erase.
ALTER TABLE erasure_jobs ADD COLUMN erase_seat INTEGER NOT NULL DEFAULT 1 CHECK (erase_seat IN (0, 1));

-- One sign-in of each kind per issuer per account (GitHub, Google, each OIDC
-- issuer), enforced by the database so two links at once can't both pass.
-- Before this change, accounts were joined by email, so an account may
-- already hold two GitHub or Google identities. Those extra rows are kept
-- (removing one would lock its owner out of that sign-in) and marked, and
-- the index skips them; every new row is covered.
ALTER TABLE login_methods ADD COLUMN legacy_extra INTEGER;
UPDATE login_methods SET legacy_extra = 1
 WHERE kind != 'email'
   AND EXISTS (
     SELECT 1 FROM login_methods o
      WHERE o.user_id = login_methods.user_id AND o.kind = login_methods.kind AND o.issuer = login_methods.issuer
        AND (o.created_at < login_methods.created_at OR (o.created_at = login_methods.created_at AND o.id < login_methods.id))
   );
CREATE UNIQUE INDEX login_methods_one_per_kind ON login_methods(user_id, kind, issuer)
  WHERE kind != 'email' AND legacy_extra IS NULL;
