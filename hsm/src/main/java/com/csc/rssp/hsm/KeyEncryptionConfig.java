package com.csc.rssp.hsm;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.Base64;

/**
 * CR-001 — Configuration properties for key encryption.
 * Reads AES-256-GCM key from environment variable via Spring property:
 *   csc.key-encryption.key-base64 = <base64-encoded 32 bytes>
 *
 * Set via environment: CSC_KEY_ENCRYPTION_KEY_BASE64
 * (Spring auto-converts CSC_KEY_ENCRYPTION_KEY_BASE64 -> csc.key-encryption.key-base64)
 */
@Component
@ConfigurationProperties(prefix = "csc.key-encryption")
public class KeyEncryptionConfig {

    private static final Logger log = LoggerFactory.getLogger(KeyEncryptionConfig.class);

    /**
     * Base64-encoded 32-byte AES key for encrypting private keys at rest.
     * Must be exactly 32 bytes (256 bits) after decoding.
     */
    private String keyBase64;

    @Value("${spring.profiles.active:}")
    private String activeProfiles;

    public String getKeyBase64() {
        return keyBase64;
    }

    public void setKeyBase64(String keyBase64) {
        this.keyBase64 = keyBase64;
    }

    /**
     * Validate that AES key is configured in production profile.
     * Prevents startup with insecure zero-byte fallback key.
     */
    @PostConstruct
    public void validateProductionKey() {
        if (activeProfiles != null && activeProfiles.contains("prod")) {
            if (keyBase64 == null || keyBase64.isBlank()) {
                throw new IllegalStateException(
                    "FATAL: csc.key-encryption.key-base64 must be configured in production. " +
                    "Set CSC_KEY_ENCRYPTION_KEY_BASE64 environment variable.");
            }
        }
    }

    /**
     * Decode and return the raw AES key bytes.
     * Falls back to a deterministic test key if not configured (dev/test only).
     */
    public byte[] getKeyBytes() {
        if (keyBase64 != null && !keyBase64.isBlank()) {
            byte[] decoded = Base64.getDecoder().decode(keyBase64);
            if (decoded.length != 32) {
                throw new IllegalStateException(
                    "csc.key-encryption.key-base64 must decode to exactly 32 bytes, got: " + decoded.length);
            }
            return decoded;
        }
        // Dev/test fallback — DO NOT use in production (blocked by @PostConstruct above)
        // 32 zero-bytes so tests don't require env vars
        log.warn("SECURITY WARNING: csc.key-encryption.key-base64 is not configured. " +
                "Using zero-byte fallback key for dev/test only. " +
                "Set CSC_KEY_ENCRYPTION_KEY_BASE64 environment variable for production.");
        return new byte[32];
    }
}
