-- V9 — Create par_requests table
-- Pushed Authorization Requests (PAR, RFC 9126) — AU-007

CREATE TABLE par_requests (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    request_uri     VARCHAR(500)    NOT NULL COMMENT 'urn:ietf:params:oauth:request_uri:{random}',
    client_id       VARCHAR(255)    NOT NULL COMMENT 'OAuth client_id',
    user_id         BIGINT          NULL COMMENT 'FK to users.id (populated at authorize step)',
    params_json     TEXT            NOT NULL COMMENT 'JSON of pushed authorization parameters',
    expires_at      DATETIME        NOT NULL,
    used            BOOLEAN         NOT NULL DEFAULT FALSE,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE INDEX uq_par_request_uri (request_uri(200)),
    INDEX idx_par_client (client_id),
    INDEX idx_par_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
