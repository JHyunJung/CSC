-- V11 — Add performance indexes for credential management queries
-- INF-004: Additional indexes not covered by table-creation migrations

-- sad_tokens: index on expires_at for expiry-based cleanup queries
CREATE INDEX idx_sad_tokens_expiry ON sad_tokens(expires_at);

-- otp_records: index on expires_at for expiry-based cleanup queries
CREATE INDEX idx_otp_records_expiry ON otp_records(expires_at);

-- audit_log: index on api_method already exists (idx_audit_api_method from V8)
-- audit_log: additional composite index for time-range queries per user
CREATE INDEX idx_audit_user_time ON audit_log(user_id, event_time);
