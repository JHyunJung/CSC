package com.csc.rssp.auth.validator;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * AU-004 — PKCE validator tests.
 * Verifies S256 enforcement and rejection of plain/missing code_challenge.
 */
class CscPkceValidatorTest {

    private CscPkceValidator validator;

    @BeforeEach
    void setUp() {
        validator = new CscPkceValidator();
    }

    @Test
    @DisplayName("AU-004: S256 code_challenge_method passes validation")
    void shouldPassWithS256Method() {
        HttpServletRequest request = mockRequest("code", "abc123challenge", "S256");
        assertDoesNotThrow(() -> validator.validate(request));
    }

    @Test
    @DisplayName("AU-004: Lowercase s256 passes validation (case-insensitive)")
    void shouldPassWithLowercaseS256() {
        HttpServletRequest request = mockRequest("code", "abc123challenge", "s256");
        assertDoesNotThrow(() -> validator.validate(request));
    }

    @Test
    @DisplayName("AU-004: Missing code_challenge_method defaults to S256 (passes)")
    void shouldPassWhenMethodOmittedButChallengePresent() {
        HttpServletRequest request = mockRequest("code", "abc123challenge", null);
        assertDoesNotThrow(() -> validator.validate(request));
    }

    @Test
    @DisplayName("AU-004: Missing code_challenge is rejected")
    void shouldRejectMissingCodeChallenge() {
        HttpServletRequest request = mockRequest("code", null, "S256");
        OAuth2AuthorizationCodeRequestAuthenticationException ex =
                assertThrows(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                        () -> validator.validate(request));
        assertTrue(ex.getError().getDescription().contains("code_challenge"));
    }

    @Test
    @DisplayName("AU-004: Empty code_challenge is rejected")
    void shouldRejectEmptyCodeChallenge() {
        HttpServletRequest request = mockRequest("code", "", "S256");
        OAuth2AuthorizationCodeRequestAuthenticationException ex =
                assertThrows(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                        () -> validator.validate(request));
        assertTrue(ex.getError().getDescription().contains("code_challenge"));
    }

    @Test
    @DisplayName("AU-004: 'plain' code_challenge_method is rejected")
    void shouldRejectPlainMethod() {
        HttpServletRequest request = mockRequest("code", "abc123challenge", "plain");
        OAuth2AuthorizationCodeRequestAuthenticationException ex =
                assertThrows(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                        () -> validator.validate(request));
        assertTrue(ex.getError().getDescription().contains("plain"));
    }

    @Test
    @DisplayName("AU-004: 'PLAIN' (uppercase) is rejected")
    void shouldRejectUppercasePlain() {
        HttpServletRequest request = mockRequest("code", "abc123challenge", "PLAIN");
        OAuth2AuthorizationCodeRequestAuthenticationException ex =
                assertThrows(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                        () -> validator.validate(request));
        assertTrue(ex.getError().getDescription().contains("plain"));
    }

    @Test
    @DisplayName("AU-004: Unsupported method 'RS256' is rejected")
    void shouldRejectUnsupportedMethod() {
        HttpServletRequest request = mockRequest("code", "abc123challenge", "RS256");
        OAuth2AuthorizationCodeRequestAuthenticationException ex =
                assertThrows(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                        () -> validator.validate(request));
        assertTrue(ex.getError().getDescription().contains("S256"));
    }

    @Test
    @DisplayName("AU-004: Non-code response_type skips PKCE validation")
    void shouldSkipValidationForNonCodeResponseType() {
        HttpServletRequest request = mockRequest("token", null, null);
        assertDoesNotThrow(() -> validator.validate(request));
    }

    @Test
    @DisplayName("AU-004: Null response_type skips PKCE validation")
    void shouldSkipValidationForNullResponseType() {
        HttpServletRequest request = mockRequest(null, null, null);
        assertDoesNotThrow(() -> validator.validate(request));
    }

    private HttpServletRequest mockRequest(String responseType, String codeChallenge, String codeChallengeMethod) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getParameter("response_type")).thenReturn(responseType);
        when(request.getParameter("code_challenge")).thenReturn(codeChallenge);
        when(request.getParameter("code_challenge_method")).thenReturn(codeChallengeMethod);
        return request;
    }
}
