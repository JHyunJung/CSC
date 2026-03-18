package com.csc.rssp.error;

import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * QA-001 — Unit tests for CscException and CscErrorResponse (BE-003).
 */
class GlobalExceptionHandlerTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    @DisplayName("CscException factory methods create correct error codes")
    void cscException_factoryMethods_createCorrectErrors() {
        CscException invalidRequest = CscException.invalidRequest("Missing field");
        assertThat(invalidRequest.getErrorCode()).isEqualTo(CscErrorResponse.INVALID_REQUEST);
        assertThat(invalidRequest.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);

        CscException notFound = CscException.credentialNotFound("cred-123");
        assertThat(notFound.getErrorCode()).isEqualTo(CscErrorResponse.CREDENTIAL_NOT_FOUND);
        assertThat(notFound.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);

        CscException sadExpired = CscException.sadExpired();
        assertThat(sadExpired.getErrorCode()).isEqualTo(CscErrorResponse.INVALID_REQUEST);
        assertThat(sadExpired.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);

        CscException tempUnavailable = CscException.temporarilyUnavailable("Too many requests");
        assertThat(tempUnavailable.getErrorCode()).isEqualTo(CscErrorResponse.TEMPORARILY_UNAVAILABLE);
        assertThat(tempUnavailable.getHttpStatus()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
    }

    @Test
    @DisplayName("CscErrorResponse serializes to correct JSON format")
    void cscErrorResponse_serializesToCorrectFormat() throws Exception {
        CscErrorResponse response = CscErrorResponse.of("invalid_request", "Missing required field");
        String json = objectMapper.writeValueAsString(response);

        assertThat(json).contains("\"error\"");
        assertThat(json).contains("\"error_description\"");
        assertThat(json).contains("invalid_request");
        assertThat(json).contains("Missing required field");
        // Verify no extra fields
        assertThat(json).doesNotContain("\"status\"");
        assertThat(json).doesNotContain("\"timestamp\"");
    }
}
