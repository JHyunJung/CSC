package com.csc.rssp.credentials;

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
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("SadService Tests")
class SadServiceTest {

    @Mock
    private SadTokenRepository sadTokenRepository;

    @InjectMocks
    private SadService sadService;

    private ObjectMapper objectMapper = new ObjectMapper();
    private Credential testCredential;
    private User testUser;

    @BeforeEach
    void setUp() {
        // Inject objectMapper via reflection since @InjectMocks doesn't inject non-mocked fields
        try {
            var field = SadService.class.getDeclaredField("objectMapper");
            field.setAccessible(true);
            field.set(sadService, objectMapper);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

        testUser = new User();
        testUser.setUserId("testUser");

        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId("cred-001");
        testCredential.setUser(testUser);
    }

    @Test
    @DisplayName("Should issue SAD token with correct properties")
    void issueSad_createsTokenWithCorrectProperties() {
        ArgumentCaptor<SadToken> tokenCaptor = ArgumentCaptor.forClass(SadToken.class);
        when(sadTokenRepository.save(tokenCaptor.capture())).thenAnswer(inv -> inv.getArgument(0));

        String sadValue = sadService.issueSad(testCredential, testUser, 3);

        assertThat(sadValue).isNotBlank();
        // SAD value should be Base64url encoded (no padding)
        assertThat(sadValue).doesNotContain("=");
        assertThat(sadValue).doesNotContain("+");
        assertThat(sadValue).doesNotContain("/");

        SadToken saved = tokenCaptor.getValue();
        assertThat(saved.getNumSignatures()).isEqualTo(3);
        assertThat(saved.getTotalSignatures()).isEqualTo(3);
        assertThat(saved.getScalLevel()).isEqualTo(1);
        assertThat(saved.getCredential()).isEqualTo(testCredential);
        assertThat(saved.getUser()).isEqualTo(testUser);
        assertThat(saved.getExpiresAt()).isAfter(LocalDateTime.now());
        assertThat(saved.getSadHash()).isNotBlank();
        assertThat(saved.getSadHash()).hasSize(64); // SHA-256 hex
    }

    @Test
    @DisplayName("SAD value should be unique for each issuance")
    void issueSad_generatesUniqueValues() {
        when(sadTokenRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        String sad1 = sadService.issueSad(testCredential, testUser, 1);
        String sad2 = sadService.issueSad(testCredential, testUser, 1);

        assertThat(sad1).isNotEqualTo(sad2);
    }

    @Test
    @DisplayName("Should validate a valid SAD token")
    void validateSad_validToken_returnsToken() {
        SadToken token = createValidToken("test-sad-value");

        String sadHash = computeSha256Hex("test-sad-value");
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(token));

        SadToken result = sadService.validateSad("test-sad-value");
        assertThat(result).isEqualTo(token);
    }

    @Test
    @DisplayName("Should throw SAD_expired for expired token")
    void validateSad_expiredToken_throwsSadExpired() {
        SadToken token = createExpiredToken("expired-sad-value");

        String sadHash = computeSha256Hex("expired-sad-value");
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> sadService.validateSad("expired-sad-value"))
            .isInstanceOf(CscException.class)
            // Per CSC V2.2 spec update: SAD expired uses invalid_request (HTTP 400)
            .extracting("errorCode").isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should throw invalid_SAD for unknown token")
    void validateSad_unknownToken_throwsInvalidSad() {
        when(sadTokenRepository.findBySadHash(any())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> sadService.validateSad("unknown-sad-value"))
            .isInstanceOf(CscException.class)
            // Per CSC V2.2 spec update: unknown SAD uses invalid_request (HTTP 400)
            .extracting("errorCode").isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should consume one signature from SAD counter")
    void consumeSignature_validToken_consumesCounter() {
        SadToken token = createValidToken("test-sad-value");
        token.setNumSignatures(2);

        String sadHash = computeSha256Hex("test-sad-value");
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(token));
        when(sadTokenRepository.consumeSignature(token.getId())).thenReturn(1);

        sadService.consumeSignature("test-sad-value");

        verify(sadTokenRepository).consumeSignature(token.getId());
    }

    @Test
    @DisplayName("Should throw when consuming exhausted SAD token")
    void consumeSignature_exhaustedToken_throws() {
        SadToken token = createValidToken("test-sad-value");
        token.setNumSignatures(0);
        token.setUsed(true);

        String sadHash = computeSha256Hex("test-sad-value");
        when(sadTokenRepository.findBySadHash(sadHash)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> sadService.consumeSignature("test-sad-value"))
            .isInstanceOf(CscException.class)
            // Per CSC V2.2 spec update: exhausted SAD uses invalid_request (HTTP 400)
            .extracting("errorCode").isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should issue SCAL2 SAD with hash binding")
    void issueSadScal2_storesHashBinding() {
        ArgumentCaptor<SadToken> tokenCaptor = ArgumentCaptor.forClass(SadToken.class);
        when(sadTokenRepository.save(tokenCaptor.capture())).thenAnswer(inv -> inv.getArgument(0));

        List<String> hashes = List.of("abc123", "def456");
        String sadValue = sadService.issueSadScal2(testCredential, testUser, 1, hashes, "2.16.840.1.101.3.4.2.1");

        assertThat(sadValue).isNotBlank();

        SadToken saved = tokenCaptor.getValue();
        assertThat(saved.getScalLevel()).isEqualTo(2);
        assertThat(saved.getHashAlgorithmOid()).isEqualTo("2.16.840.1.101.3.4.2.1");
        assertThat(saved.getBoundHashesJson()).contains("abc123");
        assertThat(saved.getBoundHashesJson()).contains("def456");
    }

    // ---- Helpers ----

    private SadToken createValidToken(String sadValue) {
        SadToken token = new SadToken();
        token.setId(1L);
        token.setSadValue(sadValue);
        token.setSadHash(computeSha256Hex(sadValue));
        token.setCredential(testCredential);
        token.setUser(testUser);
        token.setNumSignatures(1);
        token.setTotalSignatures(1);
        token.setScalLevel(1);
        token.setExpiresAt(LocalDateTime.now().plusMinutes(5));
        token.setUsed(false);
        token.setRevoked(false);
        return token;
    }

    private SadToken createExpiredToken(String sadValue) {
        SadToken token = createValidToken(sadValue);
        token.setSadHash(computeSha256Hex(sadValue));
        token.setExpiresAt(LocalDateTime.now().minusMinutes(1));
        return token;
    }

    private String computeSha256Hex(String value) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            return java.util.HexFormat.of().formatHex(digest.digest(value.getBytes()));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
