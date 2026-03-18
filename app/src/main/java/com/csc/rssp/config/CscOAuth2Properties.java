package com.csc.rssp.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * CSC OAuth2 configuration properties.
 */
@ConfigurationProperties(prefix = "csc.oauth2")
public record CscOAuth2Properties(
        String issuer,
        String clientId
) {}
