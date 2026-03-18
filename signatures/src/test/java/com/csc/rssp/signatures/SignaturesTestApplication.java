package com.csc.rssp.signatures;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * Minimal Spring Boot application for test contexts in the signatures module.
 */
@SpringBootApplication
@EntityScan("com.csc.rssp.common.entity")
@EnableJpaRepositories("com.csc.rssp.common.repository")
public class SignaturesTestApplication {
}
