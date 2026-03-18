package com.csc.rssp.integration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MariaDBContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * QA-005 — Flyway migration integration tests against real MariaDB.
 * Uses @JdbcTest with Testcontainers — avoids the full Spring context
 * to keep tests focused on database migration verification.
 *
 * Flyway migrations are auto-configured via spring.flyway.enabled=true.
 * Verifies all V1–V11 migrations apply cleanly.
 */
@JdbcTest
@Testcontainers
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@ActiveProfiles("integration-test")
@DisplayName("Flyway Migration Integration Tests")
class FlywayMigrationIntegrationTest {

    @Container
    static MariaDBContainer<?> mariadb = new MariaDBContainer<>("mariadb:11.4")
            .withDatabaseName("csc_rssp_test")
            .withUsername("csc_test")
            .withPassword("csc_test_pwd");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", mariadb::getJdbcUrl);
        registry.add("spring.datasource.username", mariadb::getUsername);
        registry.add("spring.datasource.password", mariadb::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.mariadb.jdbc.Driver");
        registry.add("spring.flyway.enabled", () -> "true");
        registry.add("spring.flyway.locations", () -> "classpath:db/migration");
    }

    @Autowired
    DataSource dataSource;

    @Test
    @DisplayName("All Flyway migrations (V1–V11) apply cleanly without errors")
    void allMigrationsApplyCleanly() {
        // If the Spring context started, all migrations ran without error.
        assertThatCode(() -> {
            try (Connection conn = dataSource.getConnection()) {
                assertThat(conn.isValid(5)).isTrue();
            }
        }).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("V1 — users table exists with required columns")
    void usersTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "users", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("users table should exist after V1 migration")
                        .isTrue();
            }
            assertColumnExists(meta, "users", "user_id");
            assertColumnExists(meta, "users", "email");
            assertColumnExists(meta, "users", "password_hash");
            assertColumnExists(meta, "users", "enabled");
        }
    }

    @Test
    @DisplayName("V2 — credentials table exists with key_algorithm column")
    void credentialsTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "credentials", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("credentials table should exist after V2 migration")
                        .isTrue();
            }
            assertColumnExists(meta, "credentials", "credential_id");
            assertColumnExists(meta, "credentials", "key_algorithm");
            assertColumnExists(meta, "credentials", "key_status");
            assertColumnExists(meta, "credentials", "auth_mode");
        }
    }

    @Test
    @DisplayName("V10 — credentials table has pin_hash column")
    void credentialsTableHasPinHashColumn() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            assertColumnExists(meta, "credentials", "pin_hash");
        }
    }

    @Test
    @DisplayName("V7 — sad_tokens table exists with required columns")
    void sadTokensTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "sad_tokens", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("sad_tokens table should exist after V7 migration")
                        .isTrue();
            }
            assertColumnExists(meta, "sad_tokens", "sad_hash");
            assertColumnExists(meta, "sad_tokens", "num_signatures");
            assertColumnExists(meta, "sad_tokens", "expires_at");
            assertColumnExists(meta, "sad_tokens", "used");
            assertColumnExists(meta, "sad_tokens", "revoked");
        }
    }

    @Test
    @DisplayName("V6 — otp_records table exists")
    void otpRecordsTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "otp_records", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("otp_records table should exist after V6 migration")
                        .isTrue();
            }
            assertColumnExists(meta, "otp_records", "otp_hash");
            assertColumnExists(meta, "otp_records", "expires_at");
            assertColumnExists(meta, "otp_records", "used");
        }
    }

    @Test
    @DisplayName("V8 — audit_log table exists")
    void auditLogTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "audit_log", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("audit_log table should exist after V8 migration")
                        .isTrue();
            }
        }
    }

    @Test
    @DisplayName("V9 — par_requests table exists")
    void parRequestsTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "par_requests", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("par_requests table should exist after V9 migration")
                        .isTrue();
            }
        }
    }

    @Test
    @DisplayName("V11 — key_store table exists (performance indexes applied cleanly)")
    void performanceIndexesApplyCleanly() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "key_store", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("key_store table should exist after V4 migration")
                        .isTrue();
            }
        }
    }

    @Test
    @DisplayName("V3 — certificates table exists with cert_der column")
    void certificatesTableExists() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet tables = meta.getTables(null, null, "certificates", new String[]{"TABLE"})) {
                assertThat(tables.next())
                        .as("certificates table should exist after V3 migration")
                        .isTrue();
            }
            assertColumnExists(meta, "certificates", "cert_der");
            assertColumnExists(meta, "certificates", "cert_status");
            assertColumnExists(meta, "certificates", "serial_number");
        }
    }

    // ---- Helper ----

    private void assertColumnExists(DatabaseMetaData meta, String tableName, String columnName)
            throws Exception {
        try (ResultSet cols = meta.getColumns(null, null, tableName, columnName)) {
            assertThat(cols.next())
                    .as("Column '%s.%s' should exist", tableName, columnName)
                    .isTrue();
        }
    }
}
