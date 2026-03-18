-- V7 — Create sad_tokens table
-- Signature Activation Data (SAD) tokens issued by credentials/authorize

CREATE TABLE sad_tokens (
    id                  BIGINT          NOT NULL AUTO_INCREMENT,
    sad_value           VARCHAR(512)    NOT NULL COMMENT 'Opaque SAD token value',
    sad_hash            VARCHAR(64)     NOT NULL COMMENT 'SHA-256 hash of sad_value for lookup',
    credential_id       BIGINT          NOT NULL COMMENT 'FK to credentials.id',
    user_id             BIGINT          NOT NULL COMMENT 'FK to users.id',
    num_signatures      INT             NOT NULL DEFAULT 1 COMMENT 'Remaining allowed signatures',
    total_signatures    INT             NOT NULL DEFAULT 1 COMMENT 'Originally requested numSignatures',
    hash_algorithm_oid  VARCHAR(100)    NULL COMMENT 'hashAlgorithmOID bound to this SAD (SCAL1 optional)',
    bound_hashes        TEXT            NULL COMMENT 'JSON array of hashes bound to this SAD (SCAL2)',
    scal_level          INT             NOT NULL DEFAULT 1 COMMENT 'SCAL level: 1 or 2',
    issued_at           DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at          DATETIME        NOT NULL,
    used                BOOLEAN         NOT NULL DEFAULT FALSE COMMENT 'True when numSignatures reaches 0',
    revoked             BOOLEAN         NOT NULL DEFAULT FALSE,
    PRIMARY KEY (id),
    INDEX idx_sad_hash (sad_hash),
    INDEX idx_sad_credential (credential_id),
    INDEX idx_sad_user (user_id),
    CONSTRAINT fk_sad_credential FOREIGN KEY (credential_id) REFERENCES credentials(id) ON DELETE CASCADE,
    CONSTRAINT fk_sad_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
