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
