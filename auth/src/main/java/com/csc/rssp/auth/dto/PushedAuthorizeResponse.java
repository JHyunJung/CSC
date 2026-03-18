package com.csc.rssp.auth.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * AU-007 — PAR response per RFC 9126.
 * Returns request_uri and expires_in.
 */
public record PushedAuthorizeResponse(
        @JsonProperty("request_uri")
        String requestUri,

        @JsonProperty("expires_in")
        int expiresIn
) {
    public static PushedAuthorizeResponse of(String requestUri) {
        return new PushedAuthorizeResponse(requestUri, 60);
    }
}
