package com.csc.rssp.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Rate limiting configuration properties.
 * INF-005: Configurable limits via application.yml — not hardcoded.
 */
@ConfigurationProperties(prefix = "csc.rate-limit")
public record RateLimitProperties(
        boolean enabled,
        int requestsPerMinute
) {
    public RateLimitProperties {
        if (requestsPerMinute <= 0) {
            throw new IllegalArgumentException("requestsPerMinute must be greater than 0");
        }
    }
}
