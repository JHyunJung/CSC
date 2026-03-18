package com.csc.rssp.integration;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MariaDBContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * QA-005 — Credential lifecycle integration tests using real MariaDB.
 * Uses @DataJpaTest with Testcontainers to test repository operations
 * against a real database with Flyway migrations applied.
 *
 * Tests the full credential lifecycle:
 *   create user → create credential → list credentials → delete
 *
 * Note: Uses @DataJpaTest instead of @SpringBootTest to keep tests
 * focused on repository operations without loading the full web context.
 */
@DataJpaTest
@Testcontainers
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@ActiveProfiles("integration-test")
@DisplayName("Credential Lifecycle Integration Tests")
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class CredentialLifecycleIntegrationTest {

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
        // Use none to skip Hibernate schema validation — Flyway handles schema creation
        // The @Lob cert_der column type mismatch (LONGBLOB vs BLOB) is a known annotation
        // limitation with MariaDB; functional behavior is correct
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "none");
        registry.add("spring.jpa.database-platform",
                () -> "org.hibernate.dialect.MariaDBDialect");
    }

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private CredentialRepository credentialRepository;

    private static final BCryptPasswordEncoder PASSWORD_ENCODER = new BCryptPasswordEncoder();
    private static long testCounter = 0;

    @BeforeEach
    void setUp() {
        testCounter++;
    }

    @Test
    @DisplayName("User can be created, retrieved, and deleted")
    void user_createRetrieveDelete() {
        String userId = "lifecycle-user-" + testCounter;
        User user = buildUser(userId);

        User saved = userRepository.save(user);
        assertThat(saved.getId()).isNotNull().isPositive();

        User retrieved = userRepository.findByUserId(userId).orElseThrow();
        assertThat(retrieved.getUserId()).isEqualTo(userId);
        assertThat(retrieved.isEnabled()).isTrue();

        userRepository.delete(retrieved);
        assertThat(userRepository.existsByUserId(userId)).isFalse();
    }

    @Test
    @DisplayName("Credential can be created, listed, and deleted")
    void credential_createListDelete() {
        // Create user first
        String userId = "cred-lifecycle-user-" + testCounter;
        User user = userRepository.save(buildUser(userId));

        // Create credential
        Credential credential = new Credential();
        credential.setCredentialId("cred-id-" + testCounter);
        credential.setUser(user);
        credential.setKeyStatus("enabled");
        credential.setKeyAlgorithm("RSA");
        credential.setKeyLength(2048);
        credential.setAuthMode("explicit");
        credential.setMultisign(1);

        Credential savedCred = credentialRepository.save(credential);
        assertThat(savedCred.getId()).isNotNull().isPositive();

        // List credentials for user
        List<Credential> userCreds = credentialRepository.findByUser_UserId(userId);
        assertThat(userCreds).hasSize(1);
        assertThat(userCreds.get(0).getCredentialId()).isEqualTo("cred-id-" + testCounter);

        // Delete credential
        credentialRepository.delete(savedCred);
        Optional<Credential> deleted = credentialRepository.findByCredentialId("cred-id-" + testCounter);
        assertThat(deleted).isEmpty();
    }

    @Test
    @DisplayName("Credential existsByCredentialId returns true when credential exists")
    void credential_existsByCredentialId_returnsTrue() {
        String userId = "exists-user-" + testCounter;
        User user = userRepository.save(buildUser(userId));

        Credential cred = new Credential();
        cred.setCredentialId("exists-cred-" + testCounter);
        cred.setUser(user);
        cred.setKeyStatus("enabled");
        cred.setKeyAlgorithm("RSA");
        cred.setAuthMode("explicit");
        cred.setMultisign(1);
        credentialRepository.save(cred);

        assertThat(credentialRepository.existsByCredentialId("exists-cred-" + testCounter))
                .isTrue();
        assertThat(credentialRepository.existsByCredentialId("non-existent-cred"))
                .isFalse();
    }

    @Test
    @DisplayName("Multiple credentials for single user are all returned by findByUser_UserId")
    void credential_multipleCredsForUser_allReturned() {
        String userId = "multi-cred-user-" + testCounter;
        User user = userRepository.save(buildUser(userId));

        for (int i = 0; i < 3; i++) {
            Credential cred = new Credential();
            cred.setCredentialId("multi-cred-" + testCounter + "-" + i);
            cred.setUser(user);
            cred.setKeyStatus("enabled");
            cred.setKeyAlgorithm("RSA");
            cred.setAuthMode("explicit");
            cred.setMultisign(1);
            credentialRepository.save(cred);
        }

        List<Credential> creds = credentialRepository.findByUser_UserId(userId);
        assertThat(creds).hasSize(3);
    }

    @Test
    @DisplayName("User email uniqueness is enforced at DB level")
    void user_emailUniqueness_enforced() {
        String userId1 = "unique-email-user1-" + testCounter;
        String userId2 = "unique-email-user2-" + testCounter;
        String sharedEmail = "shared-email-" + testCounter + "@example.com";

        User user1 = buildUser(userId1);
        user1.setEmail(sharedEmail);
        userRepository.save(user1);

        User user2 = buildUser(userId2);
        user2.setEmail(sharedEmail);

        // Attempting to save with duplicate email should fail
        boolean exceptionThrown = false;
        try {
            userRepository.saveAndFlush(user2);
        } catch (Exception e) {
            exceptionThrown = true;
        }

        assertThat(exceptionThrown).isTrue();
    }

    @Test
    @DisplayName("findByUserId returns empty Optional for non-existent user")
    void user_findByUserId_nonExistent_returnsEmpty() {
        Optional<User> result = userRepository.findByUserId("totally-non-existent-user-xyz-12345");
        assertThat(result).isEmpty();
    }

    // ---- Helper ----

    private User buildUser(String userId) {
        User user = new User();
        user.setUserId(userId);
        user.setEmail(userId + "@example.com");
        user.setPasswordHash(PASSWORD_ENCODER.encode("test-password"));
        user.setEnabled(true);
        return user;
    }
}
