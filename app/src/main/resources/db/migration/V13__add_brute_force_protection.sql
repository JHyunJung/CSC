-- V13 — Brute-force protection columns for OTP and PIN
-- A04-04: OTP brute-force prevention (max 3 attempts per OTP)
-- A07-07: PIN failed attempt tracking with credential-level locking

-- OTP failed attempts counter
ALTER TABLE otp_records ADD COLUMN failed_attempts INT NOT NULL DEFAULT 0 COMMENT 'Failed validation attempts for this OTP';

-- Credential PIN brute-force protection
ALTER TABLE credentials ADD COLUMN pin_failed_attempts INT NOT NULL DEFAULT 0 COMMENT 'Consecutive failed PIN attempts';
ALTER TABLE credentials ADD COLUMN pin_locked_until DATETIME NULL COMMENT 'PIN locked until this time after too many failures';
