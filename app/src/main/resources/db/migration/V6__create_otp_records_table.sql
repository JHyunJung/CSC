-- V6 — Create otp_records table
-- One-Time Passwords for credentials/sendOTP + credentials/authorize flow

CREATE TABLE otp_records (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    credential_id   BIGINT          NOT NULL COMMENT 'FK to credentials.id',
    user_id         BIGINT          NOT NULL COMMENT 'FK to users.id',
    otp_hash        VARCHAR(64)     NOT NULL COMMENT 'SHA-256 hash of the OTP value',
    issued_at       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      DATETIME        NOT NULL,
    used            BOOLEAN         NOT NULL DEFAULT FALSE,
    used_at         DATETIME        NULL,
    delivery_method VARCHAR(20)     NOT NULL DEFAULT 'email' COMMENT 'email|sms(stub)',
    delivery_target VARCHAR(255)    NOT NULL COMMENT 'Email address or phone number',
    PRIMARY KEY (id),
    INDEX idx_otp_credential (credential_id),
    INDEX idx_otp_user (user_id),
    CONSTRAINT fk_otp_credential FOREIGN KEY (credential_id) REFERENCES credentials(id) ON DELETE CASCADE,
    CONSTRAINT fk_otp_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
