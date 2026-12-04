-- Login methods: the person behind an account signs in with one or more
-- linked methods.
--
-- Identity is the `users` row and its personal `accounts` row. It never
-- depends on a GitHub id. GitHub, an OpenID Connect identity service (for
-- example the Al Ummah auth service, which itself offers email codes, Google
-- and passkeys), Google and an email link are each a login method linked to
-- that person.
--
-- Accounts are never merged by email. A method is linked only when it
-- creates a brand-new account, or when the signed-in person links it and
-- verifies it (src/lib/users.ts).
CREATE TABLE login_methods (
  id           TEXT PRIMARY KEY,                 -- lm_<hex>
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL CHECK (kind IN ('github', 'oidc', 'google', 'email')),
  -- Who vouches for `subject`: 'github.com', 'accounts.google.com', 'email',
  -- or the OIDC issuer URL. Moving to another issuer makes new identities.
  issuer       TEXT NOT NULL,
  -- The stable id the method proves: github → the numeric user id;
  -- oidc → the token's `properties.id` (never `sub`, which changes);
  -- google → the OIDC `sub`; email → the normalised address.
  subject      TEXT NOT NULL,
  -- The provider's *verified* email when last used, shown on the account
  -- page. Never used to find or merge accounts. Null when none was verified.
  email        TEXT,
  data_json    TEXT,                             -- per-kind public data; never a secret or token
  verified_at  INTEGER NOT NULL,
  last_used_at INTEGER,
  created_at   INTEGER NOT NULL,
  UNIQUE (kind, issuer, subject)
);
CREATE INDEX login_methods_user_idx ON login_methods(user_id);

-- Existing GitHub and Google sign-ins become linked methods of the same user.
INSERT INTO login_methods (id, user_id, kind, issuer, subject, email, data_json, verified_at, last_used_at, created_at)
SELECT 'lm_' || lower(hex(randomblob(16))), user_id, provider,
       CASE provider WHEN 'github' THEN 'github.com' ELSE 'accounts.google.com' END,
       provider_user_id, email, NULL, created_at, NULL, created_at
  FROM oauth_identities;

-- A user with no provider identity signed up with an email link, so the email
-- link stays their login method. Users who came from GitHub or Google don't
-- get email sign-in added for them.
INSERT INTO login_methods (id, user_id, kind, issuer, subject, email, data_json, verified_at, last_used_at, created_at)
SELECT 'lm_' || lower(hex(randomblob(16))), u.id, 'email', 'email', u.email, u.email, NULL,
       COALESCE(u.email_verified_at, u.created_at), NULL, u.created_at
  FROM users u
 WHERE NOT EXISTS (SELECT 1 FROM oauth_identities o WHERE o.user_id = u.id);

DROP TABLE oauth_identities;

-- OAuth states live ten minutes, so the table is rebuilt rather than copied:
-- it now accepts the OIDC provider, and in "link" mode it names the signed-in
-- user who started linking. The callback links only if that same user is
-- still signed in. A sign-in that is mid-flight during the deploy restarts.
DROP TABLE oauth_states;
CREATE TABLE oauth_states (
  state_hash    TEXT PRIMARY KEY,
  provider      TEXT NOT NULL CHECK (provider IN ('github', 'google', 'oidc')),
  code_verifier TEXT NOT NULL,
  redirect_to   TEXT,
  link_user_id  TEXT,
  expires_at    INTEGER NOT NULL
);
