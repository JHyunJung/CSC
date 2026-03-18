package com.csc.rssp.common.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * BE-006 — clientData parameter support.
 *
 * Per CSC API V2.2 spec: clientData is an optional opaque string passed by the client
 * (Base64-encoded, max 500 characters). The RSSP must echo it back in the response.
 * It may contain client-side context data (transaction ID, application identifier, etc.).
 *
 * This utility handles validation and echo logic.
 */
public final class ClientDataUtil {

    private static final Logger log = LoggerFactory.getLogger(ClientDataUtil.class);
    private static final int MAX_CLIENT_DATA_LENGTH = 500;

    private ClientDataUtil() {}

    /**
     * Validate that clientData is within spec limits.
     * Returns true if valid (or null — clientData is always optional).
     */
    public static boolean isValid(String clientData) {
        if (clientData == null) {
            return true;
        }
        if (clientData.length() > MAX_CLIENT_DATA_LENGTH) {
            log.debug("clientData exceeds max length of {}: {} chars", MAX_CLIENT_DATA_LENGTH, clientData.length());
            return false;
        }
        return true;
    }

    /**
     * Decode Base64-encoded clientData to a UTF-8 string for logging/inspection.
     * Returns null if clientData is null or not valid Base64.
     * Do NOT log decoded content in production.
     */
    public static String decodeForLogging(String clientData) {
        if (clientData == null) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(clientData);
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            // Not Base64 — clientData may be a plain string per spec
            return clientData;
        }
    }
}
