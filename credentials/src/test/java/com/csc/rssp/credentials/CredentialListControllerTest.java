package com.csc.rssp.credentials;

import com.csc.rssp.common.dto.credentials.CredentialsListRequest;
import com.csc.rssp.common.dto.credentials.CredentialsListResponse;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.credentials.controller.CredentialListController;
import com.csc.rssp.credentials.service.CredentialListService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;

import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("CredentialListController Tests")
class CredentialListControllerTest {

    @Mock
    private CredentialListService credentialListService;

    @Mock
    private Authentication authentication;

    @InjectMocks
    private CredentialListController controller;

    /**
     * Helper: build a default (all-null) CredentialsListRequest.
     * CredentialsListRequest has 10 fields:
     * userID, credentialInfo, certificates, certInfo, authInfo, onlyValid,
     * lang, clientData, pageToken, maxResults
     */
    private CredentialsListRequest emptyRequest() {
        return new CredentialsListRequest(
            null, null, null, null, null, null, null, null, null, null);
    }

    @Test
    @DisplayName("Should return credential IDs for authenticated user")
    void list_returnsCredentialIds() {
        when(authentication.getName()).thenReturn("testUser");

        CredentialsListResponse mockResponse = new CredentialsListResponse(
            List.of("cred-001", "cred-002"), null, null);
        when(credentialListService.listCredentials(eq("testUser"), any()))
            .thenReturn(mockResponse);

        ResponseEntity<CredentialsListResponse> response = controller.list(emptyRequest(), authentication);

        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().credentialIDs()).containsExactly("cred-001", "cred-002");
    }

    @Test
    @DisplayName("Should use default request when body is null")
    void list_nullBody_usesDefaultRequest() {
        when(authentication.getName()).thenReturn("testUser");

        CredentialsListResponse mockResponse = new CredentialsListResponse(
            List.of("cred-001"), null, null);
        when(credentialListService.listCredentials(eq("testUser"), any()))
            .thenReturn(mockResponse);

        ResponseEntity<CredentialsListResponse> response = controller.list(null, authentication);

        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody().credentialIDs()).containsExactly("cred-001");
    }

    @Test
    @DisplayName("Should propagate CscException from service")
    void list_serviceThrowsCscException_propagates() {
        when(authentication.getName()).thenReturn("testUser");
        when(credentialListService.listCredentials(eq("testUser"), any()))
            .thenThrow(CscException.unauthorized("User not found"));

        assertThatThrownBy(() -> controller.list(emptyRequest(), authentication))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("invalid_token");
    }

    @Test
    @DisplayName("Should return empty list when user has no credentials")
    void list_noCredentials_returnsEmptyList() {
        when(authentication.getName()).thenReturn("testUser");

        CredentialsListResponse emptyResponse = new CredentialsListResponse(List.of(), null, null);
        when(credentialListService.listCredentials(eq("testUser"), any()))
            .thenReturn(emptyResponse);

        ResponseEntity<CredentialsListResponse> response = controller.list(emptyRequest(), authentication);

        assertThat(response.getBody().credentialIDs()).isEmpty();
    }

    @Test
    @DisplayName("Should filter only valid credentials when onlyValid=true (CRED-M1)")
    void list_onlyValid_delegatesToService() {
        when(authentication.getName()).thenReturn("testUser");

        CredentialsListResponse filteredResponse = new CredentialsListResponse(
            List.of("cred-001"), null, null);
        when(credentialListService.listCredentials(eq("testUser"), any()))
            .thenReturn(filteredResponse);

        // Pass onlyValid=true in the request
        CredentialsListRequest request = new CredentialsListRequest(
            null, null, null, null, null, Boolean.TRUE, null, null, null, null);
        ResponseEntity<CredentialsListResponse> response = controller.list(request, authentication);

        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody().credentialIDs()).containsExactly("cred-001");
        verify(credentialListService).listCredentials(eq("testUser"), argThat(req -> Boolean.TRUE.equals(req.onlyValid())));
    }
}
