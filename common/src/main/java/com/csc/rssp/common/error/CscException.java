package com.csc.rssp.common.error;

import org.springframework.http.HttpStatus;

/**
 * CSC API exception that carries the standard error code and HTTP status.
 * Thrown by any CSC endpoint handler and converted to CscErrorResponse by GlobalExceptionHandler.
 */
public class CscException extends RuntimeException {

    private final String errorCode;
    private final HttpStatus httpStatus;

    public CscException(String errorCode, String errorDescription, HttpStatus httpStatus) {
        super(errorDescription);
        this.errorCode = errorCode;
        this.httpStatus = httpStatus;
    }

    public CscException(String errorCode, String errorDescription, HttpStatus httpStatus, Throwable cause) {
        super(errorDescription, cause);
        this.errorCode = errorCode;
        this.httpStatus = httpStatus;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public HttpStatus getHttpStatus() {
        return httpStatus;
    }

    // ---- Factory methods for common CSC errors ----

    public static CscException invalidRequest(String description) {
        return new CscException(CscErrorResponse.INVALID_REQUEST, description, HttpStatus.BAD_REQUEST);
    }

    public static CscException unauthorized(String description) {
        return new CscException(CscErrorResponse.INVALID_TOKEN, description, HttpStatus.UNAUTHORIZED);
    }

    public static CscException authenticationError(String description) {
        return new CscException(CscErrorResponse.AUTHENTICATION_ERROR, description, HttpStatus.BAD_REQUEST);
    }

    public static CscException accessDenied(String description) {
        return new CscException(CscErrorResponse.ACCESS_DENIED, description, HttpStatus.FORBIDDEN);
    }

    public static CscException credentialNotFound(String credentialID) {
        return new CscException(CscErrorResponse.CREDENTIAL_NOT_FOUND,
                "Credential not found: " + credentialID, HttpStatus.BAD_REQUEST);
    }

    /**
     * SAD validation failure — per CSC V2.2 spec, use invalid_request (not custom codes).
     */
    public static CscException invalidSad(String description) {
        return new CscException(CscErrorResponse.INVALID_REQUEST, description, HttpStatus.BAD_REQUEST);
    }

    /**
     * SAD expired — per CSC V2.2 spec, use invalid_request with descriptive message.
     */
    public static CscException sadExpired() {
        return new CscException(CscErrorResponse.INVALID_REQUEST,
                "SAD expired", HttpStatus.BAD_REQUEST);
    }

    public static CscException invalidAuthenticationData(String description) {
        return new CscException(CscErrorResponse.INVALID_AUTHENTICATION_DATA,
                description, HttpStatus.BAD_REQUEST);
    }

    public static CscException invalidHash(String description) {
        return new CscException(CscErrorResponse.INVALID_HASH,
                description, HttpStatus.FORBIDDEN);
    }

    public static CscException notSupported(String feature) {
        return new CscException(CscErrorResponse.NOT_SUPPORTED,
                "Operation not supported: " + feature, HttpStatus.NOT_IMPLEMENTED);
    }

    public static CscException serverError(String description) {
        return new CscException(CscErrorResponse.SERVER_ERROR, description, HttpStatus.INTERNAL_SERVER_ERROR);
    }

    public static CscException temporarilyUnavailable(String description) {
        return new CscException(CscErrorResponse.TEMPORARILY_UNAVAILABLE,
                description, HttpStatus.TOO_MANY_REQUESTS);
    }
}
