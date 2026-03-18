-- V1 — Create users table
-- CSC RSSP user accounts (auth/login, OAuth resource owner)

CREATE TABLE users (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    user_id         VARCHAR(100)    NOT NULL COMMENT 'Unique user identifier (login name / email)',
    email           VARCHAR(255)    NOT NULL COMMENT 'Email address for OTP delivery',
    password_hash   VARCHAR(255)    NOT NULL COMMENT 'BCrypt-hashed password',
    enabled         BOOLEAN         NOT NULL DEFAULT TRUE,
    locked          BOOLEAN         NOT NULL DEFAULT FALSE,
    failed_attempts INT             NOT NULL DEFAULT 0,
    locked_until    DATETIME        NULL COMMENT 'Account locked until this time',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE INDEX uq_users_user_id (user_id),
    UNIQUE INDEX uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
