package com.csc.rssp.auth.util;

import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import org.springframework.http.HttpStatus;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Utility for decoding HTTP Basic Authentication headers.
 * Extracted from AuthLoginController and PushedAuthorizationController to eliminate duplication.
 */
public final class BasicAuthDecoder {

    private BasicAuthDecoder() {
        // utility class
    }

    /**
     * Decode HTTP Basic auth header.
     *
     * @param authorizationHeader "Basic {base64(user:pass)}"
     * @return [username, password]
     * @throws CscException if the header is malformed or Base64 is invalid
     */
    public static String[] decode(String authorizationHeader) {
        try {
            String base64Credentials = authorizationHeader.substring("Basic ".length()).trim();
            byte[] credentialBytes = Base64.getDecoder().decode(base64Credentials);
            String credentials = new String(credentialBytes, StandardCharsets.UTF_8);

            int colonIndex = credentials.indexOf(':');
            if (colonIndex < 0) {
                throw new CscException(
                        CscErrorResponse.INVALID_REQUEST,
                        "Invalid Basic auth format: missing colon separator",
                        HttpStatus.BAD_REQUEST
                );
            }

            return new String[]{
                    credentials.substring(0, colonIndex),
                    credentials.substring(colonIndex + 1)
            };
        } catch (IllegalArgumentException ex) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "Invalid Base64 encoding in Authorization header",
                    HttpStatus.BAD_REQUEST
            );
        }
    }
}
