-- Fresh sign-in (action levels v2, owner answer v2-9).
--
-- When this session's person last proved they are present: an email sign-in
-- link was used, or Google's verified id_token said the password (or other
-- login) was entered within the fresh-sign-in window. NULL means "not fresh",
-- e.g. a GitHub sign-in, or a Google sign-in that reused an old Google login.
-- Sessions created before this migration are not fresh.
ALTER TABLE sessions ADD COLUMN fresh_auth_at INTEGER;
