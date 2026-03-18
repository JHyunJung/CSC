-- V10 — Add BCrypt-hashed PIN column to credentials table
-- Required for credentials/authorize explicit auth (CR-007)

ALTER TABLE credentials
    ADD COLUMN pin_hash VARCHAR(255) NULL COMMENT 'BCrypt-hashed PIN for explicit authorization';
