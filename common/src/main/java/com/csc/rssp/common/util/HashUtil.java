package com.csc.rssp.common.util;

import com.csc.rssp.common.error.CscException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Shared cryptographic hash utilities.
 * SHA-256 is always available in Java SE — NoSuchAlgorithmException is a
 * programming error, not a runtime condition, so it is surfaced as a server error.
 */
public final class HashUtil {

    private HashUtil() {}

    /**
     * Returns the SHA-256 hex digest of the given value (UTF-8 encoded).
     *
     * @param value the plain-text value to hash
     * @return lowercase hex-encoded SHA-256 digest
     */
    public static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw CscException.serverError("SHA-256 not available");
        }
    }
}
