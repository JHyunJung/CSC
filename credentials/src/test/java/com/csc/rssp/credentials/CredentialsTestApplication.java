package com.csc.rssp.credentials;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * Minimal Spring Boot application for @WebMvcTest context in credentials module tests.
 * Only used in test scope.
 */
@SpringBootApplication
@EntityScan("com.csc.rssp.common.entity")
@EnableJpaRepositories("com.csc.rssp.common.repository")
public class CredentialsTestApplication {
}
