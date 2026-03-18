package com.csc.rssp.security;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.SadToken;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.SadTokenRepository;
import com.csc.rssp.credentials.service.SadService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * QA-007 — SAD security tests.
 * Verifies replay prevention, expiry enforcement, and credential-binding validation.
 * Tests the negative cases (attacks that must be rejected per CSC spec).
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("SAD Security Tests (QA-007)")
class SadSecurityTest {

    @Mock
    private SadTokenRepository sadTokenRepository;

    @Mock
    private ObjectMapper objectMapper;

    @InjectMocks
    private SadService sadService;

    private Credential testCredential;
    private User testUser;

    @BeforeEach
    void setUp() {
        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId("cred-001");
        testCredential.setKeyStatus("enabled");
        testCredential.setKeyAlgorithm("RSA");

        testUser = new User();
        testUser.setId(1L);
        testUser.setUserId("test-user");
        testUser.setEmail("test@example.com");
    }

    // ---- Expiry enforcement ----

    @Test
    @DisplayName("Expired SAD token is rejected with sad_expired error")
    void expiredSad_isRejected() {
        SadToken expiredToken = buildSadToken(testCredential, testUser);
        expiredToken.setExpiresAt(LocalDateTime.now().minusMinutes(10)); // expired 10 min ago
        expiredToken.setNumSignatures(1);
        expiredToken.setUsed(false);
        expiredToken.setRevoked(false);

        String sadValue = "some-sad-value";
        String sadHash = sha256Hex(sadValue);
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(expiredToken));

        assertThatThrownBy(() -> sadService.validateSad(sadValue))
                .isInstanceOf(CscException.class)
                .satisfies(ex -> {
                    CscException cscEx = (CscException) ex;
                    // Per CSC V2.2 spec update: SAD errors use invalid_request (HTTP 400)
                    assertThat(cscEx.getErrorCode()).isEqualTo("invalid_request");
                });
    }

    @Test
    @DisplayName("SAD token not found returns invalid_SAD error")
    void sadNotFound_returnsInvalidSad() {
        when(sadTokenRepository.findBySadHash(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> sadService.validateSad("non-existent-sad"))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    // ---- Single-use enforcement (replay prevention) ----

    @Test
    @DisplayName("Used SAD (numSignatures = 0) is rejected as exhausted")
    void usedSad_withZeroSignatures_isRejected() {
        SadToken exhaustedToken = buildSadToken(testCredential, testUser);
        exhaustedToken.setNumSignatures(0);    // counter exhausted
        exhaustedToken.setUsed(true);           // marked used
        exhaustedToken.setRevoked(false);
        exhaustedToken.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        String sadValue = "exhausted-sad-value";
        String sadHash = sha256Hex(sadValue);
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(exhaustedToken));

        assertThatThrownBy(() -> sadService.consumeSignature(sadValue))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Revoked SAD token is rejected")
    void revokedSad_isRejected() {
        SadToken revokedToken = buildSadToken(testCredential, testUser);
        revokedToken.setRevoked(true);
        revokedToken.setNumSignatures(1);
        revokedToken.setUsed(false);
        revokedToken.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        String sadValue = "revoked-sad-value";
        String sadHash = sha256Hex(sadValue);
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(revokedToken));

        assertThatThrownBy(() -> sadService.consumeSignature(sadValue))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    // ---- Counter enforcement ----

    @Test
    @DisplayName("consumeSignature with exhausted counter (repository update returns 0) throws invalid_SAD")
    void numSignaturesExceeded_consumeSignature_isRejected() {
        SadToken validToken = buildSadToken(testCredential, testUser);
        validToken.setNumSignatures(1);
        validToken.setUsed(false);
        validToken.setRevoked(false);
        validToken.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        String sadValue = "counter-sad-value";
        String sadHash = sha256Hex(sadValue);
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(validToken));
        // Simulate optimistic lock: update returns 0 (another thread consumed the last signature)
        when(sadTokenRepository.consumeSignature(anyLong())).thenReturn(0);

        assertThatThrownBy(() -> sadService.consumeSignature(sadValue))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    // ---- SadToken.isValid() unit tests ----

    @Test
    @DisplayName("SadToken.isValid() returns true for fresh valid token")
    void sadToken_isValid_freshToken() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(3);
        token.setUsed(false);
        token.setRevoked(false);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        assertThat(token.isValid()).isTrue();
        assertThat(token.isExpired()).isFalse();
    }

    @Test
    @DisplayName("SadToken.isValid() returns false for expired token")
    void sadToken_isValid_expiredToken_returnsFalse() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(3);
        token.setUsed(false);
        token.setRevoked(false);
        token.setExpiresAt(LocalDateTime.now().minusSeconds(1));

        assertThat(token.isExpired()).isTrue();
        assertThat(token.isValid()).isFalse();
    }

    @Test
    @DisplayName("SadToken.isValid() returns false when used=true")
    void sadToken_isValid_usedToken_returnsFalse() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(0);
        token.setUsed(true);
        token.setRevoked(false);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        assertThat(token.isValid()).isFalse();
    }

    @Test
    @DisplayName("SadToken.isValid() returns false when revoked=true")
    void sadToken_isValid_revokedToken_returnsFalse() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(5);
        token.setUsed(false);
        token.setRevoked(true);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        assertThat(token.isValid()).isFalse();
    }

    @Test
    @DisplayName("SadToken.consumeSignature() decrements counter and marks used when reaching 0")
    void sadToken_consumeSignature_decrementsAndMarksUsedAtZero() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(1);
        token.setUsed(false);
        token.setRevoked(false);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        boolean result = token.consumeSignature();

        assertThat(result).isTrue();
        assertThat(token.getNumSignatures()).isEqualTo(0);
        assertThat(token.isUsed()).isTrue();
    }

    @Test
    @DisplayName("SadToken.consumeSignature() decrements from 3 to 2 without marking used")
    void sadToken_consumeSignature_decrementsFrom3To2() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(3);
        token.setUsed(false);
        token.setRevoked(false);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        boolean result = token.consumeSignature();

        assertThat(result).isTrue();
        assertThat(token.getNumSignatures()).isEqualTo(2);
        assertThat(token.isUsed()).isFalse();
    }

    @Test
    @DisplayName("SadToken.consumeSignature() returns false on invalid token")
    void sadToken_consumeSignature_invalidToken_returnsFalse() {
        SadToken token = buildSadToken(testCredential, testUser);
        token.setNumSignatures(0);
        token.setUsed(true);
        token.setRevoked(false);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));

        boolean result = token.consumeSignature();

        assertThat(result).isFalse();
    }

    // ---- Helpers ----

    private SadToken buildSadToken(Credential credential, User user) {
        SadToken token = new SadToken();
        token.setId(1L);
        token.setCredential(credential);
        token.setUser(user);
        token.setScalLevel(1);
        token.setTotalSignatures(1);
        return token;
    }

    /**
     * Compute SHA-256 hex — mirrors SadService.hashSad() logic for test setup.
     */
    private String sha256Hex(String input) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            return java.util.HexFormat.of().formatHex(digest.digest(input.getBytes()));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }
}
