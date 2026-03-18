package com.csc.rssp.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * CSC RSSP configuration properties.
 * All configuration loaded via @ConfigurationPropertiesScan.
 * No hardcoded secrets — all via environment variables in application.yml.
 */
@ConfigurationProperties(prefix = "csc.rssp")
public record CscRsspProperties(
        String name,
        String logo,
        String region,
        String lang,
        String description,
        String baseUrl
) {}
