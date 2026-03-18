-- V4 — Create key_store table
-- Encrypted private key material (software HSM)
-- Private keys stored AES-256-GCM encrypted — never in plaintext

CREATE TABLE key_store (
    id                  BIGINT          NOT NULL AUTO_INCREMENT,
    credential_id       BIGINT          NOT NULL COMMENT 'FK to credentials.id (1:1)',
    key_algorithm       VARCHAR(20)     NOT NULL COMMENT 'RSA or EC',
    key_length          INT             NULL COMMENT 'RSA key length in bits',
    key_curve           VARCHAR(20)     NULL COMMENT 'EC curve name',
    encrypted_key       LONGBLOB        NOT NULL COMMENT 'AES-256-GCM encrypted private key (PKCS#8 DER)',
    encryption_iv       VARBINARY(16)   NOT NULL COMMENT 'AES-GCM IV (12 bytes)',
    encryption_tag      VARBINARY(32)   NOT NULL COMMENT 'AES-GCM authentication tag (16 bytes)',
    key_version         INT             NOT NULL DEFAULT 1 COMMENT 'Key rotation version',
    public_key_der      BLOB            NOT NULL COMMENT 'DER-encoded public key (SubjectPublicKeyInfo)',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE INDEX uq_key_store_credential (credential_id),
    CONSTRAINT fk_key_store_credential FOREIGN KEY (credential_id) REFERENCES credentials(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
