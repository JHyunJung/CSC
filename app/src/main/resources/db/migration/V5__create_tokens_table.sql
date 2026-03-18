-- V5 — Create tokens table
-- OAuth 2.0 access tokens and refresh tokens for auth/login (non-AS tokens)
-- Spring Authorization Server manages its own token store; this table is for
-- auth/login-issued service tokens only.

CREATE TABLE tokens (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    token_value     VARCHAR(512)    NOT NULL COMMENT 'Opaque token value (SHA-256 indexed)',
    token_hash      VARCHAR(64)     NOT NULL COMMENT 'SHA-256 hash of token_value for lookup',
    token_type      VARCHAR(20)     NOT NULL COMMENT 'access|refresh|service',
    user_id         BIGINT          NOT NULL COMMENT 'FK to users.id',
    scope           VARCHAR(500)    NULL COMMENT 'Granted scopes (space-separated)',
    issued_at       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      DATETIME        NOT NULL,
    revoked         BOOLEAN         NOT NULL DEFAULT FALSE,
    revoked_at      DATETIME        NULL,
    PRIMARY KEY (id),
    INDEX idx_tokens_hash (token_hash),
    INDEX idx_tokens_user (user_id),
    CONSTRAINT fk_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
