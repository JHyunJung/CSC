package com.csc.rssp.auth.service;

import com.csc.rssp.auth.customizer.AuthorizationDetailsProcessor;
import com.csc.rssp.auth.dto.PushedAuthorizeRequest;
import com.csc.rssp.auth.dto.PushedAuthorizeResponse;
import com.csc.rssp.common.entity.ParRequest;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.ParRequestRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * AU-007 — Pushed Authorization Request (PAR) service tests.
 */
class PushedAuthorizationServiceTest {

    private ParRequestRepository parRequestRepository;
    private AuthorizationDetailsProcessor authDetailsProcessor;
    private PushedAuthorizationService service;

    @BeforeEach
    void setUp() {
        parRequestRepository = mock(ParRequestRepository.class);
        authDetailsProcessor = new AuthorizationDetailsProcessor(new ObjectMapper());
        service = new PushedAuthorizationService(
                parRequestRepository,
                new ObjectMapper(),
                authDetailsProcessor
        );
    }

    @Test
    @DisplayName("AU-007: PAR creates request_uri with correct prefix and 60s expiry")
    void shouldCreateParWithCorrectFormat() {
        when(parRequestRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        PushedAuthorizeRequest request = createValidParRequest();
        PushedAuthorizeResponse response = service.push(request, "csc-client");

        assertNotNull(response);
        assertTrue(response.requestUri().startsWith("urn:ietf:params:oauth:request_uri:"));
        assertEquals(60, response.expiresIn());

        // Verify DB save
        ArgumentCaptor<ParRequest> captor = ArgumentCaptor.forClass(ParRequest.class);
        verify(parRequestRepository).save(captor.capture());
        ParRequest saved = captor.getValue();
        assertEquals("csc-client", saved.getClientId());
        assertFalse(saved.isUsed());
        assertNotNull(saved.getParamsJson());
    }

    @Test
    @DisplayName("AU-007: PAR rejects missing code_challenge")
    void shouldRejectMissingCodeChallenge() {
        PushedAuthorizeRequest request = new PushedAuthorizeRequest(
                "csc-client", "secret", "code", "service",
                "https://localhost/callback", "state123", null, "S256",
                null, null, null, null, null, null, null, null
        );

        CscException ex = assertThrows(CscException.class,
                () -> service.push(request, "csc-client"));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-007: PAR rejects 'plain' code_challenge_method")
    void shouldRejectPlainMethod() {
        PushedAuthorizeRequest request = new PushedAuthorizeRequest(
                "csc-client", "secret", "code", "service",
                "https://localhost/callback", "state123", "challenge", "plain",
                null, null, null, null, null, null, null, null
        );

        CscException ex = assertThrows(CscException.class,
                () -> service.push(request, "csc-client"));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-007: PAR rejects non-code response_type")
    void shouldRejectNonCodeResponseType() {
        PushedAuthorizeRequest request = new PushedAuthorizeRequest(
                "csc-client", "secret", "token", "service",
                "https://localhost/callback", "state123", "challenge", "S256",
                null, null, null, null, null, null, null, null
        );

        CscException ex = assertThrows(CscException.class,
                () -> service.push(request, "csc-client"));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-007: PAR retrieve returns stored params and marks as used")
    void shouldRetrieveAndMarkAsUsed() {
        ParRequest parRequest = new ParRequest();
        parRequest.setRequestUri("urn:ietf:params:oauth:request_uri:test-123");
        parRequest.setClientId("csc-client");
        parRequest.setParamsJson("{\"response_type\":\"code\",\"scope\":\"service\"}");
        parRequest.setExpiresAt(LocalDateTime.now().plusSeconds(30));
        parRequest.setUsed(false);

        when(parRequestRepository.findByRequestUri("urn:ietf:params:oauth:request_uri:test-123"))
                .thenReturn(Optional.of(parRequest));
        when(parRequestRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        var params = service.retrieve("urn:ietf:params:oauth:request_uri:test-123");
        assertNotNull(params);
        assertEquals("code", params.get("response_type"));
        assertEquals("service", params.get("scope"));

        // Verify marked as used
        assertTrue(parRequest.isUsed());
        verify(parRequestRepository).save(parRequest);
    }

    @Test
    @DisplayName("AU-007: PAR retrieve rejects already-used request_uri")
    void shouldRejectUsedPar() {
        ParRequest parRequest = new ParRequest();
        parRequest.setRequestUri("urn:ietf:params:oauth:request_uri:used-123");
        parRequest.setUsed(true);
        parRequest.setExpiresAt(LocalDateTime.now().plusSeconds(30));

        when(parRequestRepository.findByRequestUri("urn:ietf:params:oauth:request_uri:used-123"))
                .thenReturn(Optional.of(parRequest));

        CscException ex = assertThrows(CscException.class,
                () -> service.retrieve("urn:ietf:params:oauth:request_uri:used-123"));
        assertEquals("invalid_request", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("already been used"));
    }

    @Test
    @DisplayName("AU-007: PAR retrieve rejects expired request_uri")
    void shouldRejectExpiredPar() {
        ParRequest parRequest = new ParRequest();
        parRequest.setRequestUri("urn:ietf:params:oauth:request_uri:expired-123");
        parRequest.setUsed(false);
        parRequest.setExpiresAt(LocalDateTime.now().minusSeconds(10));

        when(parRequestRepository.findByRequestUri("urn:ietf:params:oauth:request_uri:expired-123"))
                .thenReturn(Optional.of(parRequest));

        CscException ex = assertThrows(CscException.class,
                () -> service.retrieve("urn:ietf:params:oauth:request_uri:expired-123"));
        assertEquals("invalid_request", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("expired"));
    }

    @Test
    @DisplayName("AU-007: PAR retrieve rejects unknown request_uri")
    void shouldRejectUnknownPar() {
        when(parRequestRepository.findByRequestUri(any())).thenReturn(Optional.empty());

        CscException ex = assertThrows(CscException.class,
                () -> service.retrieve("urn:ietf:params:oauth:request_uri:unknown"));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-007+AU-008: PAR with valid authorization_details passes")
    void shouldAcceptValidRar() {
        when(parRequestRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        String rar = "[{\"type\":\"credential\",\"credentialID\":\"c1\",\"hashAlgorithmOID\":\"2.16.840.1.101.3.4.2.1\"}]";
        PushedAuthorizeRequest request = new PushedAuthorizeRequest(
                "csc-client", "secret", "code", "credential",
                "https://localhost/callback", "state123", "challenge", "S256",
                null, null, null, null, null, null, null, rar
        );

        PushedAuthorizeResponse response = service.push(request, "csc-client");
        assertNotNull(response.requestUri());
    }

    @Test
    @DisplayName("AU-007+AU-008: PAR with invalid authorization_details is rejected")
    void shouldRejectInvalidRar() {
        String rar = "[{\"type\":\"invalid_type\"}]";
        PushedAuthorizeRequest request = new PushedAuthorizeRequest(
                "csc-client", "secret", "code", "credential",
                "https://localhost/callback", "state123", "challenge", "S256",
                null, null, null, null, null, null, null, rar
        );

        CscException ex = assertThrows(CscException.class,
                () -> service.push(request, "csc-client"));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    private PushedAuthorizeRequest createValidParRequest() {
        return new PushedAuthorizeRequest(
                "csc-client", "secret", "code", "service",
                "https://localhost/callback", "state123", "challenge-value", "S256",
                null, null, null, null, null, null, null, null
        );
    }
}
