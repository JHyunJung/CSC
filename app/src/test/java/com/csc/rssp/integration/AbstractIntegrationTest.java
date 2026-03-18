package com.csc.rssp.integration;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MariaDBContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * QA-005 — Base class for integration tests using Testcontainers + MariaDB.
 * All integration tests extend this class to share the same container instance.
 *
 * The MariaDB container is static so it is shared across all test classes in the JVM.
 * Flyway migrations run automatically via spring.flyway.enabled=true.
 *
 * Note: spring.main.allow-bean-definition-overriding=true is kept as a safety net
 * for any remaining bean definition conflicts in the full application context.
 * The SecurityConfig naming conflict was resolved by renaming auth module's class
 * to AuthSecurityConfig and app module's class to AppSecurityConfig.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.main.allow-bean-definition-overriding=true",
                "spring.jpa.hibernate.ddl-auto=validate",
                "spring.flyway.enabled=true"
        }
)
@Testcontainers
@ActiveProfiles("integration-test")
public abstract class AbstractIntegrationTest {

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
        // Test AES-256 key: 32 zero bytes in base64 (dev/test only — never use in production)
        registry.add("csc.key-encryption.key-base64",
                () -> "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    }
}
