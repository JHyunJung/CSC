package com.csc.rssp.credentials;

import com.csc.rssp.common.dto.credentials.CredentialsAuthorizeRequest;
import com.csc.rssp.common.dto.credentials.CredentialsAuthorizeResponse;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.UserRepository;
import com.csc.rssp.credentials.service.CredentialAuthorizeService;
import com.csc.rssp.credentials.service.OtpService;
import com.csc.rssp.credentials.service.SadService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("CredentialAuthorizeService Tests")
class CredentialAuthorizeServiceTest {

    @Mock
    private CredentialRepository credentialRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private OtpService otpService;

    @Mock
    private SadService sadService;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private CredentialAuthorizeService service;

    private User testUser;
    private Credential testCredential;
    private static final String VALID_PIN = "1234";
    private static final String VALID_OTP = "123456";
    private static final String CREDENTIAL_ID = "cred-001";

    @BeforeEach
    void setUp() {
        testUser = new User();
        testUser.setUserId("testUser");
        testUser.setEmail("test@example.com");

        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId(CREDENTIAL_ID);
        testCredential.setUser(testUser);
        testCredential.setPinHash("$2a$12$hashedpin");
        testCredential.setAuthMode("explicit");
        testCredential.setAuthExpression("PIN AND OTP");
        testCredential.setMultisign(10);
    }

    /**
     * Helper: build a CredentialsAuthorizeRequest using authData entries (CSC V2.2 format).
     * CRED-C3: PIN and OTP are passed in authData list, not as flat fields.
     */
    private CredentialsAuthorizeRequest buildRequest(String pin, String otp, Integer numSignatures) {
        List<CredentialsAuthorizeRequest.AuthDataEntry> authData = new java.util.ArrayList<>();
        if (pin != null) {
            authData.add(new CredentialsAuthorizeRequest.AuthDataEntry("PIN", pin));
        }
        if (otp != null) {
            authData.add(new CredentialsAuthorizeRequest.AuthDataEntry("OTP", otp));
        }
        return new CredentialsAuthorizeRequest(
            CREDENTIAL_ID, numSignatures, null, null,
            authData.isEmpty() ? null : authData,
            null, null);
    }

    @Test
    @DisplayName("Should authorize successfully with valid PIN and OTP — returns SAD with expiresIn")
    void authorize_validPinAndOtp_returnsSad() {
        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));
        when(passwordEncoder.matches(VALID_PIN, "$2a$12$hashedpin")).thenReturn(true);
        when(otpService.validateAndConsumeOtp(CREDENTIAL_ID, VALID_OTP)).thenReturn(true);
        when(sadService.issueSad(any(), any(), eq(1))).thenReturn("test-sad-token-value");

        CredentialsAuthorizeRequest request = buildRequest(VALID_PIN, VALID_OTP, 1);

        CredentialsAuthorizeResponse response = service.authorize("testUser", request);

        assertThat(response).isNotNull();
        assertThat(response.SAD()).isEqualTo("test-sad-token-value");
        // CRED-M5: expiresIn must be present
        assertThat(response.expiresIn()).isEqualTo(300);
    }

    @Test
    @DisplayName("Should reject invalid PIN with invalid_authentication_data error (CRED-H9)")
    void authorize_invalidPin_throwsInvalidAuthenticationData() {
        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));
        when(passwordEncoder.matches("wrongpin", "$2a$12$hashedpin")).thenReturn(false);

        CredentialsAuthorizeRequest request = buildRequest("wrongpin", null, 1);

        assertThatThrownBy(() -> service.authorize("testUser", request))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("invalid_authentication_data");
    }

    @Test
    @DisplayName("Should reject missing PIN with invalid_authentication_data error (CRED-H9)")
    void authorize_missingPin_throwsInvalidAuthenticationData() {
        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));

        CredentialsAuthorizeRequest request = buildRequest(null, VALID_OTP, 1);

        assertThatThrownBy(() -> service.authorize("testUser", request))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("invalid_authentication_data");
    }

    @Test
    @DisplayName("Should reject invalid OTP with invalid_authentication_data error (CRED-H9)")
    void authorize_invalidOtp_throwsInvalidAuthenticationData() {
        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));
        when(passwordEncoder.matches(VALID_PIN, "$2a$12$hashedpin")).thenReturn(true);
        when(otpService.validateAndConsumeOtp(CREDENTIAL_ID, "wrongotp")).thenReturn(false);

        CredentialsAuthorizeRequest request = buildRequest(VALID_PIN, "wrongotp", 1);

        assertThatThrownBy(() -> service.authorize("testUser", request))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("invalid_authentication_data");
    }

    @Test
    @DisplayName("Should reject credential belonging to different user")
    void authorize_wrongUser_throwsCredentialNotFound() {
        User anotherUser = new User();
        anotherUser.setUserId("anotherUser");
        testCredential.setUser(anotherUser);

        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));

        CredentialsAuthorizeRequest request = buildRequest(VALID_PIN, VALID_OTP, 1);

        assertThatThrownBy(() -> service.authorize("testUser", request))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("credential_not_found");
    }

    @Test
    @DisplayName("Should reject null numSignatures — numSignatures is REQUIRED (CRED-H7)")
    void authorize_nullNumSignatures_throwsInvalidRequest() {
        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));
        when(passwordEncoder.matches(VALID_PIN, "$2a$12$hashedpin")).thenReturn(true);
        when(otpService.validateAndConsumeOtp(CREDENTIAL_ID, VALID_OTP)).thenReturn(true);

        CredentialsAuthorizeRequest request = buildRequest(VALID_PIN, VALID_OTP, null);

        assertThatThrownBy(() -> service.authorize("testUser", request))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Should reject numSignatures exceeding multisign limit (CRED-H8)")
    void authorize_numSignaturesExceedsMultisign_throwsInvalidRequest() {
        // testCredential.multisign = 10
        when(userRepository.findByUserId("testUser")).thenReturn(Optional.of(testUser));
        when(credentialRepository.findByCredentialId(CREDENTIAL_ID)).thenReturn(Optional.of(testCredential));
        when(passwordEncoder.matches(VALID_PIN, "$2a$12$hashedpin")).thenReturn(true);
        when(otpService.validateAndConsumeOtp(CREDENTIAL_ID, VALID_OTP)).thenReturn(true);

        CredentialsAuthorizeRequest request = buildRequest(VALID_PIN, VALID_OTP, 11);

        assertThatThrownBy(() -> service.authorize("testUser", request))
            .isInstanceOf(CscException.class)
            .extracting("errorCode").isEqualTo("invalid_request");
    }
}
