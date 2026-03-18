package com.csc.rssp.common.error;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.stream.Collectors;

/**
 * BE-003 — Global exception handler for all CSC API endpoints.
 * Maps exceptions to CSC standard error format: {"error": "...", "error_description": "..."}
 * Handles: 400, 401, 403, 404, 429, 500, 501, 503
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /**
     * Handle CSC-specific exceptions (most common path).
     */
    @ExceptionHandler(CscException.class)
    public ResponseEntity<CscErrorResponse> handleCscException(CscException ex) {
        log.warn("CSC error [{}]: {}", ex.getErrorCode(), ex.getMessage());
        return ResponseEntity
                .status(ex.getHttpStatus())
                .body(CscErrorResponse.of(ex.getErrorCode(), ex.getMessage()));
    }

    /**
     * Handle bean validation errors (400 invalid_request).
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<CscErrorResponse> handleValidationException(MethodArgumentNotValidException ex) {
        String description = ex.getBindingResult().getFieldErrors().stream()
                .map(FieldError::getDefaultMessage)
                .collect(Collectors.joining("; "));
        log.warn("Validation error: {}", description);
        return ResponseEntity
                .status(HttpStatus.BAD_REQUEST)
                .body(CscErrorResponse.of(CscErrorResponse.INVALID_REQUEST, description));
    }

    /**
     * Handle malformed JSON body (400 invalid_request).
     */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<CscErrorResponse> handleMessageNotReadable(HttpMessageNotReadableException ex) {
        log.warn("Malformed request body: {}", ex.getMessage());
        return ResponseEntity
                .status(HttpStatus.BAD_REQUEST)
                .body(CscErrorResponse.of(CscErrorResponse.INVALID_REQUEST, "Malformed request body"));
    }

    /**
     * Handle Spring Security authentication failures (401 invalid_token).
     */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<CscErrorResponse> handleAuthenticationException(AuthenticationException ex) {
        log.warn("Authentication failed: {}", ex.getMessage());
        return ResponseEntity
                .status(HttpStatus.UNAUTHORIZED)
                .body(CscErrorResponse.of(CscErrorResponse.INVALID_TOKEN, ex.getMessage()));
    }

    /**
     * Handle Spring Security access denied (403 access_denied).
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<CscErrorResponse> handleAccessDeniedException(AccessDeniedException ex) {
        log.warn("Access denied: {}", ex.getMessage());
        return ResponseEntity
                .status(HttpStatus.FORBIDDEN)
                .body(CscErrorResponse.of(CscErrorResponse.ACCESS_DENIED, ex.getMessage()));
    }

    /**
     * Handle resource not found (404 — not part of CSC spec but defensive).
     */
    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<CscErrorResponse> handleNoResourceFoundException(NoResourceFoundException ex) {
        return ResponseEntity
                .status(HttpStatus.NOT_FOUND)
                .body(CscErrorResponse.of(CscErrorResponse.INVALID_REQUEST,
                        "Endpoint not found: " + ex.getResourcePath()));
    }

    /**
     * Handle UnsupportedOperationException → 501 not_supported.
     */
    @ExceptionHandler(UnsupportedOperationException.class)
    public ResponseEntity<CscErrorResponse> handleUnsupportedOperation(UnsupportedOperationException ex) {
        log.warn("Unsupported operation: {}", ex.getMessage());
        return ResponseEntity
                .status(HttpStatus.NOT_IMPLEMENTED)
                .body(CscErrorResponse.of(CscErrorResponse.NOT_SUPPORTED,
                        ex.getMessage() != null ? ex.getMessage() : "Operation not supported"));
    }

    /**
     * Handle service unavailable → 503 temporarily_unavailable.
     */
    @ExceptionHandler(org.springframework.web.context.request.async.AsyncRequestNotUsableException.class)
    public ResponseEntity<CscErrorResponse> handleServiceUnavailable(Exception ex) {
        log.error("Service unavailable: {}", ex.getMessage());
        return ResponseEntity
                .status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(CscErrorResponse.of(CscErrorResponse.TEMPORARILY_UNAVAILABLE,
                        "Service temporarily unavailable"));
    }

    /**
     * Catch-all for unexpected exceptions → 500 server_error.
     * Never expose internal error details in production.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<CscErrorResponse> handleGenericException(Exception ex) {
        log.error("Unexpected error: {}", ex.getMessage(), ex);
        return ResponseEntity
                .status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(CscErrorResponse.of(CscErrorResponse.SERVER_ERROR,
                        "An internal server error occurred"));
    }
}
