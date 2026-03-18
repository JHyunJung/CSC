-- V12 — Security hardening: remove plaintext token and SAD values from DB.
-- Only hashes are needed for lookup/revocation. Storing plaintext is unnecessary risk.

-- 1. Clear existing plaintext values
UPDATE tokens SET token_value = '' WHERE token_value IS NOT NULL AND token_value != '';
UPDATE sad_tokens SET sad_value = '' WHERE sad_value IS NOT NULL AND sad_value != '';

-- 2. Alter columns to allow empty/default values (cannot drop NOT NULL due to existing Flyway history)
ALTER TABLE tokens MODIFY COLUMN token_value VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'Deprecated: no longer stores plaintext. Lookup via token_hash only.';
ALTER TABLE sad_tokens MODIFY COLUMN sad_value VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'Deprecated: no longer stores plaintext. Lookup via sad_hash only.';
