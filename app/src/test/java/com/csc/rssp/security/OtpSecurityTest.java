package com.csc.rssp.security;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.OtpRecord;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.OtpRecordRepository;
import com.csc.rssp.common.repository.UserRepository;
import com.csc.rssp.credentials.service.OtpService;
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
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * QA-007 — OTP security tests.
 * Verifies that:
 *   - Expired OTPs are rejected
 *   - Used (consumed) OTPs cannot be reused (single-use enforcement)
 *   - Wrong OTP values are rejected
 *   - OtpRecord.isValid() helper behaves correctly
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("OTP Security Tests (QA-007)")
class OtpSecurityTest {

    @Mock
    private OtpRecordRepository otpRecordRepository;

    @Mock
    private CredentialRepository credentialRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private com.csc.rssp.credentials.service.OtpDeliveryService otpDeliveryService;

    @InjectMocks
    private OtpService otpService;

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
        testCredential.setUser(testUser);
    }

    // ---- Expired OTP ----

    @Test
    @DisplayName("Expired OTP is rejected — no valid record found via repository")
    void expiredOtp_isRejected() {
        // Repository returns empty (no valid OTP found) because OTP is expired
        when(otpRecordRepository.findValidOtpForCredential(
                eq("cred-001"), any(LocalDateTime.class)))
                .thenReturn(Optional.empty()); // expired OTPs are filtered out by query

        boolean result = otpService.validateAndConsumeOtp("cred-001", "123456");

        assertThat(result).isFalse();
        verify(otpRecordRepository, never()).markUsed(anyLong(), any());
    }

    // ---- Reused OTP (single-use enforcement) ----

    @Test
    @DisplayName("Used OTP cannot be reused — repository returns empty after first use")
    void reusedOtp_isRejected() {
        // After first use, the query for valid OTPs returns empty
        when(otpRecordRepository.findValidOtpForCredential(
                eq("cred-001"), any(LocalDateTime.class)))
                .thenReturn(Optional.empty()); // already used — filtered by used=false in query

        boolean result = otpService.validateAndConsumeOtp("cred-001", "654321");

        assertThat(result).isFalse();
        verify(otpRecordRepository, never()).markUsed(anyLong(), any());
    }

    // ---- Wrong OTP ----

    @Test
    @DisplayName("Wrong OTP value is rejected even when valid record exists")
    void wrongOtp_isRejected() {
        OtpRecord validRecord = buildOtpRecord(testCredential, testUser);
        validRecord.setExpiresAt(LocalDateTime.now().plusMinutes(5));
        validRecord.setUsed(false);
        // Store hash of "123456"
        validRecord.setOtpHash(sha256Hex("123456"));

        when(otpRecordRepository.findValidOtpForCredential(
                eq("cred-001"), any(LocalDateTime.class)))
                .thenReturn(Optional.of(validRecord));

        // Provide wrong OTP
        boolean result = otpService.validateAndConsumeOtp("cred-001", "999999");

        assertThat(result).isFalse();
        verify(otpRecordRepository, never()).markUsed(anyLong(), any());
    }

    // ---- Correct OTP ----

    @Test
    @DisplayName("Correct OTP is validated and consumed (single-use)")
    void correctOtp_isValidatedAndConsumed() {
        String correctOtp = "123456";
        OtpRecord validRecord = buildOtpRecord(testCredential, testUser);
        validRecord.setId(42L);
        validRecord.setExpiresAt(LocalDateTime.now().plusMinutes(5));
        validRecord.setUsed(false);
        validRecord.setOtpHash(sha256Hex(correctOtp));

        when(otpRecordRepository.findValidOtpForCredential(
                eq("cred-001"), any(LocalDateTime.class)))
                .thenReturn(Optional.of(validRecord));

        boolean result = otpService.validateAndConsumeOtp("cred-001", correctOtp);

        assertThat(result).isTrue();
        verify(otpRecordRepository).markUsed(eq(42L), any(LocalDateTime.class));
    }

    // ---- OtpRecord.isValid() unit tests ----

    @Test
    @DisplayName("OtpRecord.isValid() returns true for fresh unused OTP")
    void otpRecord_isValid_freshRecord_returnsTrue() {
        OtpRecord record = buildOtpRecord(testCredential, testUser);
        record.setExpiresAt(LocalDateTime.now().plusMinutes(5));
        record.setUsed(false);

        assertThat(record.isValid()).isTrue();
        assertThat(record.isExpired()).isFalse();
    }

    @Test
    @DisplayName("OtpRecord.isValid() returns false for expired OTP")
    void otpRecord_isValid_expiredRecord_returnsFalse() {
        OtpRecord record = buildOtpRecord(testCredential, testUser);
        record.setExpiresAt(LocalDateTime.now().minusSeconds(1)); // just expired
        record.setUsed(false);

        assertThat(record.isExpired()).isTrue();
        assertThat(record.isValid()).isFalse();
    }

    @Test
    @DisplayName("OtpRecord.isValid() returns false for used OTP")
    void otpRecord_isValid_usedRecord_returnsFalse() {
        OtpRecord record = buildOtpRecord(testCredential, testUser);
        record.setExpiresAt(LocalDateTime.now().plusMinutes(5));
        record.setUsed(true); // already consumed

        assertThat(record.isValid()).isFalse();
    }

    @Test
    @DisplayName("OtpRecord.isValid() returns false for OTP expiring exactly now")
    void otpRecord_isValid_expiringNow_returnsFalse() throws InterruptedException {
        OtpRecord record = buildOtpRecord(testCredential, testUser);
        record.setExpiresAt(LocalDateTime.now().minusNanos(1)); // just past expiry
        record.setUsed(false);

        assertThat(record.isValid()).isFalse();
    }

    // ---- No valid OTP for credential ----

    @Test
    @DisplayName("validateAndConsumeOtp returns false when no OTP exists for credential")
    void noOtpForCredential_returnsFalse() {
        when(otpRecordRepository.findValidOtpForCredential(
                eq("no-otp-cred"), any(LocalDateTime.class)))
                .thenReturn(Optional.empty());

        boolean result = otpService.validateAndConsumeOtp("no-otp-cred", "000000");

        assertThat(result).isFalse();
        verify(otpRecordRepository, never()).markUsed(anyLong(), any());
    }

    // ---- Helpers ----

    private OtpRecord buildOtpRecord(Credential credential, User user) {
        OtpRecord record = new OtpRecord();
        record.setCredential(credential);
        record.setUser(user);
        record.setDeliveryMethod("email");
        record.setDeliveryTarget(user.getEmail());
        return record;
    }

    private String sha256Hex(String input) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            return java.util.HexFormat.of().formatHex(digest.digest(input.getBytes()));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }
}
