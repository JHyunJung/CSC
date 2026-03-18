-- V8 — Create audit_log table
-- All CSC API calls logged for compliance (INF-006)
-- Partition by month recommended for production volumes

CREATE TABLE audit_log (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    event_time      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'Millisecond precision',
    user_id         BIGINT          NULL COMMENT 'FK to users.id (null for unauthenticated requests)',
    api_method      VARCHAR(100)    NOT NULL COMMENT 'CSC API method name, e.g. credentials/authorize',
    http_method     VARCHAR(10)     NOT NULL COMMENT 'HTTP method: POST, GET',
    request_path    VARCHAR(500)    NOT NULL,
    credential_id   VARCHAR(255)    NULL COMMENT 'credentialID if applicable',
    result          VARCHAR(20)     NOT NULL COMMENT 'SUCCESS|ERROR',
    error_code      VARCHAR(100)    NULL COMMENT 'CSC error code if result=ERROR',
    client_ip       VARCHAR(45)     NULL COMMENT 'IPv4 or IPv6 client address',
    user_agent      VARCHAR(500)    NULL,
    duration_ms     INT             NULL COMMENT 'Request processing time in milliseconds',
    PRIMARY KEY (id),
    INDEX idx_audit_event_time (event_time),
    INDEX idx_audit_user_id (user_id),
    INDEX idx_audit_api_method (api_method),
    INDEX idx_audit_credential (credential_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
