package com.csc.rssp.common.error;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * CSC API V2.2 standard error response format.
 * All CSC API errors must return: {"error": "...", "error_description": "..."}
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CscErrorResponse(
        @JsonProperty("error")
        String error,

        @JsonProperty("error_description")
        String errorDescription
) {
    // CSC Standard error codes (V2.2)
    public static final String INVALID_REQUEST = "invalid_request";
    public static final String UNAUTHORIZED_CLIENT = "unauthorized_client";
    public static final String ACCESS_DENIED = "access_denied";
    public static final String UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type";
    public static final String INVALID_SCOPE = "invalid_scope";
    public static final String SERVER_ERROR = "server_error";
    public static final String TEMPORARILY_UNAVAILABLE = "temporarily_unavailable";
    public static final String INVALID_TOKEN = "invalid_token";
    public static final String INSUFFICIENT_SCOPE = "insufficient_scope";
    public static final String NOT_SUPPORTED = "not_supported";
    public static final String CREDENTIAL_NOT_FOUND = "credential_not_found";
    public static final String AUTHENTICATION_ERROR = "authentication_error";
    public static final String INVALID_AUTHENTICATION_DATA = "invalid_authentication_data";
    public static final String INVALID_HASH = "invalid_hash";

    public static CscErrorResponse of(String error, String description) {
        return new CscErrorResponse(error, description);
    }
}
