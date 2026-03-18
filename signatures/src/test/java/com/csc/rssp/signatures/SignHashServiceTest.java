package com.csc.rssp.signatures;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.signatures.SignHashRequest;
import com.csc.rssp.common.dto.signatures.SignHashResponse;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.service.CredentialAccessValidator;
import com.csc.rssp.credentials.service.SadValidator;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.service.SignHashService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.csc.rssp.common.entity.User;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("SignHashService Tests")
class SignHashServiceTest {

    @Mock
    private CredentialAccessValidator credentialAccessValidator;

    @Mock
    private KeyManagementService keyManagementService;

    @Mock
    private SadValidator sadValidator;

    @InjectMocks
    private SignHashService signHashService;

    private Credential testCredential;
    private String validHashBase64;
    private byte[] fakeSignature;
    private static final String TEST_USER_ID = "test-user";

    @BeforeEach
    void setUp() throws Exception {
        User testUser = new User();
        testUser.setUserId(TEST_USER_ID);

        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId("cred-001");
        testCredential.setKeyStatus("enabled");
        testCredential.setKeyAlgorithm("RSA");
        testCredential.setUser(testUser);

        // SHA-256 hash of "test data"
        byte[] hash = MessageDigest.getInstance("SHA-256").digest("test data".getBytes());
        validHashBase64 = Base64.getEncoder().encodeToString(hash);

        fakeSignature = new byte[256]; // Simulate RSA-2048 signature
        for (int i = 0; i < fakeSignature.length; i++) fakeSignature[i] = (byte) (i & 0xFF);
    }

    @Test
    @DisplayName("Should sign a single hash successfully")
    void signHash_validRequest_returnsSignatures() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        when(keyManagementService.sign(eq(1L), any(), eq("SHA256withRSA")))
                .thenReturn(fakeSignature);
        doNothing().when(sadValidator).validateAndConsume(anyString(), anyString());

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        SignHashResponse response = signHashService.signHash(request, TEST_USER_ID);

        assertThat(response.signatures()).hasSize(1);
        assertThat(response.responseID()).isNotBlank();
        // Verify signature is Base64 encoded
        byte[] decoded = Base64.getDecoder().decode(response.signatures().get(0));
        assertThat(decoded).isEqualTo(fakeSignature);
    }

    @Test
    @DisplayName("Should sign multiple hashes with single SAD")
    void signHash_multipleHashes_signsAll() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        when(keyManagementService.sign(eq(1L), any(), eq("SHA256withRSA")))
                .thenReturn(fakeSignature);
        doNothing().when(sadValidator).validateAndConsume(anyString(), anyString());

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64, validHashBase64, validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        SignHashResponse response = signHashService.signHash(request, TEST_USER_ID);

        assertThat(response.signatures()).hasSize(3);
        verify(keyManagementService, times(3)).sign(eq(1L), any(), eq("SHA256withRSA"));
    }

    @Test
    @DisplayName("Should throw credential_not_found when credential does not exist")
    void signHash_unknownCredential_throws() {
        when(credentialAccessValidator.validateWithKeyStore("unknown", TEST_USER_ID))
                .thenThrow(CscException.credentialNotFound("unknown"));

        SignHashRequest request = new SignHashRequest(
                "unknown",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        assertThatThrownBy(() -> signHashService.signHash(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("credential_not_found");
    }

    @Test
    @DisplayName("Should throw invalid_request when key is disabled")
    void signHash_disabledKey_throws() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenThrow(CscException.invalidRequest("Credential key is not enabled: cred-001"));

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        assertThatThrownBy(() -> signHashService.signHash(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should throw invalid_request for unsupported hashAlgorithmOID")
    void signHash_unsupportedHashAlgo_throws() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                "9.9.9.9.9.9",  // unsupported OID
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        assertThatThrownBy(() -> signHashService.signHash(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should throw invalid_request for unsupported signAlgo OID")
    void signHash_unsupportedSignAlgo_throws() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                "9.9.9.9.9",   // unsupported OID
                null, null, null
        );

        assertThatThrownBy(() -> signHashService.signHash(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should throw invalid_SAD when SAD is missing")
    void signHash_missingSad_throws() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                null,  // missing SAD
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        assertThatThrownBy(() -> signHashService.signHash(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                // Per CSC V2.2 spec update: missing SAD uses invalid_request (HTTP 400)
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should map ECDSA OID correctly")
    void signHash_ecdsaAlgo_mapsToCorrectJca() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        when(keyManagementService.sign(eq(1L), any(), eq("SHA256withECDSA")))
                .thenReturn(new byte[64]);
        doNothing().when(sadValidator).validateAndConsume(anyString(), anyString());

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_ECDSA_SHA256,  // ECDSA OID
                null, null, null
        );

        SignHashResponse response = signHashService.signHash(request, TEST_USER_ID);

        assertThat(response.signatures()).hasSize(1);
        verify(keyManagementService).sign(eq(1L), any(), eq("SHA256withECDSA"));
    }

    @Test
    @DisplayName("ResponseID should be unique per call")
    void signHash_responseIdIsUnique() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        when(keyManagementService.sign(any(), any(), any())).thenReturn(fakeSignature);
        doNothing().when(sadValidator).validateAndConsume(anyString(), anyString());

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        String id1 = signHashService.signHash(request, TEST_USER_ID).responseID();
        String id2 = signHashService.signHash(request, TEST_USER_ID).responseID();

        assertThat(id1).isNotEqualTo(id2);
    }

    @Test
    @DisplayName("Should throw access_denied when credential belongs to another user")
    void signHash_wrongOwner_throwsAccessDenied() {
        when(credentialAccessValidator.validateWithKeyStore("cred-001", "other-user"))
                .thenThrow(CscException.accessDenied("Credential does not belong to the authenticated user"));

        SignHashRequest request = new SignHashRequest(
                "cred-001",
                "test-sad-value",
                List.of(validHashBase64),
                CscConstants.OID_SHA256,
                CscConstants.OID_RSA_SHA256,
                null, null, null
        );

        assertThatThrownBy(() -> signHashService.signHash(request, "other-user"))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("access_denied");
    }
}
