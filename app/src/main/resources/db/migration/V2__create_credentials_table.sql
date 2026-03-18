-- V2 — Create credentials table
-- CSC credential entries (key pair + certificate binding)

CREATE TABLE credentials (
    id                  BIGINT          NOT NULL AUTO_INCREMENT,
    credential_id       VARCHAR(255)    NOT NULL COMMENT 'CSC credentialID (UUID or custom format)',
    user_id             BIGINT          NOT NULL COMMENT 'FK to users.id',
    description         VARCHAR(500)    NULL COMMENT 'Human-readable label',
    signature_qualifier VARCHAR(100)    NULL COMMENT 'e.g. eu_eidas_qes, eu_eidas_aes',
    key_status          VARCHAR(20)     NOT NULL DEFAULT 'enabled' COMMENT 'enabled|disabled',
    key_algorithm       VARCHAR(20)     NOT NULL COMMENT 'RSA or EC',
    key_length          INT             NULL COMMENT 'RSA key size in bits (2048, 3072, 4096)',
    key_curve           VARCHAR(20)     NULL COMMENT 'EC curve name (P-256, P-384)',
    auth_mode           VARCHAR(20)     NOT NULL DEFAULT 'explicit' COMMENT 'explicit|implicit',
    auth_expression     VARCHAR(255)    NULL COMMENT 'AND/OR expression for auth factors',
    multisign           INT             NOT NULL DEFAULT 1 COMMENT 'Max number of signatures per SAD',
    lang                VARCHAR(10)     NULL COMMENT 'Preferred language',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE INDEX uq_credentials_credential_id (credential_id),
    INDEX idx_credentials_user_id (user_id),
    CONSTRAINT fk_credentials_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
