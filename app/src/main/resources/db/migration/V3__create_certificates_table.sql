-- V3 — Create certificates table
-- X.509 certificates bound to credentials

CREATE TABLE certificates (
    id                  BIGINT          NOT NULL AUTO_INCREMENT,
    credential_id       BIGINT          NOT NULL COMMENT 'FK to credentials.id',
    cert_order          INT             NOT NULL DEFAULT 0 COMMENT '0=end-entity, 1=intermediate, 2+=root',
    cert_status         VARCHAR(20)     NOT NULL DEFAULT 'valid' COMMENT 'valid|expired|revoked|suspended',
    serial_number       VARCHAR(100)    NOT NULL COMMENT 'Hex-encoded X.509 serial number',
    subject_dn          VARCHAR(500)    NOT NULL COMMENT 'Subject Distinguished Name',
    issuer_dn           VARCHAR(500)    NOT NULL COMMENT 'Issuer Distinguished Name',
    valid_from          DATETIME        NOT NULL COMMENT 'Certificate notBefore',
    valid_to            DATETIME        NOT NULL COMMENT 'Certificate notAfter',
    cert_der            LONGBLOB        NOT NULL COMMENT 'DER-encoded certificate bytes',
    cert_sha256         VARCHAR(64)     NOT NULL COMMENT 'SHA-256 fingerprint (hex) of DER cert',
    revocation_reason   VARCHAR(50)     NULL COMMENT 'CRL revocation reason if revoked',
    revoked_at          DATETIME        NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    INDEX idx_certificates_credential_id (credential_id),
    INDEX idx_certificates_serial (serial_number),
    CONSTRAINT fk_certificates_credential FOREIGN KEY (credential_id) REFERENCES credentials(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
