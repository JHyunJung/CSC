package com.csc.rssp.auth.controller;

import com.csc.rssp.auth.dto.AuthRevokeRequest;
import com.csc.rssp.common.entity.Token;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.TokenRepository;
import com.csc.rssp.common.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * AU-010 — auth/revoke controller tests.
 */
class AuthRevokeControllerTest {

    private TokenRepository tokenRepository;
    private UserRepository userRepository;
    private AuthRevokeController controller;

    @BeforeEach
    void setUp() {
        tokenRepository = mock(TokenRepository.class);
        userRepository = mock(UserRepository.class);
        controller = new AuthRevokeController(tokenRepository, userRepository);
    }

    @Test
    @DisplayName("AU-010: Revoke specific token returns 204")
    void shouldRevokeSpecificToken() {
        Jwt jwt = createJwt("testuser");
        Token dbToken = new Token();
        dbToken.setTokenType("access");
        User user = new User();
        user.setId(1L);
        dbToken.setUser(user);
        when(tokenRepository.findByTokenHash(any())).thenReturn(Optional.of(dbToken));

        AuthRevokeRequest request = new AuthRevokeRequest("some-token-value", null, null);
        ResponseEntity<Void> response = controller.revoke(jwt, request);

        assertEquals(204, response.getStatusCode().value());
        verify(tokenRepository).revokeByHash(any(), any());
    }

    @Test
    @DisplayName("AU-010: Revoke with null request body throws invalid_request")
    void shouldRejectNullRequestBody() {
        Jwt jwt = createJwt("testuser");

        CscException ex = assertThrows(CscException.class,
                () -> controller.revoke(jwt, null));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-010: Missing Bearer token throws unauthorized")
    void shouldRejectMissingBearerToken() {
        CscException ex = assertThrows(CscException.class,
                () -> controller.revoke(null, null));
        assertEquals("invalid_token", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-010: Unknown token returns 400 invalid_request")
    void shouldRejectUnknownToken() {
        Jwt jwt = createJwt("testuser");
        when(tokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());

        AuthRevokeRequest request = new AuthRevokeRequest("unknown-token", null, null);
        CscException ex = assertThrows(CscException.class,
                () -> controller.revoke(jwt, request));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-010: Revoking refresh_token cascade-revokes access tokens")
    void shouldCascadeRevokeAccessTokensOnRefreshRevoke() {
        Jwt jwt = createJwt("testuser");
        User user = new User();
        user.setId(1L);
        user.setUserId("testuser");
        Token refreshToken = new Token();
        refreshToken.setTokenType("refresh");
        refreshToken.setUser(user);
        when(tokenRepository.findByTokenHash(any())).thenReturn(Optional.of(refreshToken));

        AuthRevokeRequest request = new AuthRevokeRequest("refresh-token-value", "refresh_token", null);
        ResponseEntity<Void> response = controller.revoke(jwt, request);

        assertEquals(204, response.getStatusCode().value());
        verify(tokenRepository).revokeByUserAndType(eq(1L), eq("access"), any());
        verify(tokenRepository).revokeByHash(any(), any());
    }

    private Jwt createJwt(String subject) {
        return new Jwt(
                "token-value",
                Instant.now(),
                Instant.now().plusSeconds(3600),
                Map.of("alg", "RS256"),
                Map.of("sub", subject, "scope", "service")
        );
    }
}
