package com.csc.rssp.credentials.service;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.OtpRecord;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.OtpRecordRepository;
import com.csc.rssp.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.csc.rssp.common.util.HashUtil;
import java.security.SecureRandom;
import java.time.LocalDateTime;

/**
 * CR-009 — OTP generation, storage, delivery, and validation.
 * OTPs: 6-digit numeric, valid 5 minutes, stored as SHA-256 hash, single-use.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OtpService {

    private static final int OTP_LENGTH = 6;
    private static final int OTP_EXPIRY_SECONDS = 300; // 5 minutes
    private static final int MAX_OTP_ATTEMPTS = 3;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final OtpRecordRepository otpRecordRepository;
    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final OtpDeliveryService otpDeliveryService;

    /**
     * Generate, store, and deliver an OTP for the given credential.
     */
    @Transactional
    public void sendOtp(String userId, String credentialID) {
        User user = userRepository.findByUserId(userId)
            .orElseThrow(() -> CscException.unauthorized("User not found"));

        Credential credential = credentialRepository.findByCredentialId(credentialID)
            .orElseThrow(() -> CscException.credentialNotFound(credentialID));

        // Verify ownership
        if (!credential.getUser().getUserId().equals(userId)) {
            throw CscException.credentialNotFound(credentialID);
        }

        // Generate 6-digit OTP
        String otp = generateOtp();
        String otpHash = hashOtp(otp);

        // Save OTP record
        OtpRecord record = new OtpRecord();
        record.setCredential(credential);
        record.setUser(user);
        record.setOtpHash(otpHash);
        record.setExpiresAt(LocalDateTime.now().plusSeconds(OTP_EXPIRY_SECONDS));
        record.setDeliveryMethod("email");
        record.setDeliveryTarget(user.getEmail());
        otpRecordRepository.save(record);

        // Deliver OTP
        otpDeliveryService.deliver(user.getEmail(), otp);

        log.info("OTP sent for credentialId={}, userId={}", credentialID, userId);
    }

    /**
     * Validate an OTP against the stored hash for the given credential.
     * Marks the OTP as used immediately if valid.
     *
     * @return true if valid and marked used; false if invalid/expired
     */
    @Transactional
    public boolean validateAndConsumeOtp(String credentialID, String otpValue) {
        OtpRecord record = otpRecordRepository
            .findValidOtpForCredential(credentialID, LocalDateTime.now())
            .orElse(null);

        if (record == null) {
            log.warn("No valid OTP found for credentialId={}", credentialID);
            return false;
        }

        // Brute-force protection: invalidate after MAX_OTP_ATTEMPTS failed attempts
        if (record.getFailedAttempts() >= MAX_OTP_ATTEMPTS) {
            otpRecordRepository.markUsed(record.getId(), LocalDateTime.now());
            log.warn("OTP invalidated due to {} failed attempts for credentialId={}",
                    record.getFailedAttempts(), credentialID);
            return false;
        }

        String providedHash = hashOtp(otpValue);
        if (!providedHash.equals(record.getOtpHash())) {
            otpRecordRepository.incrementFailedAttempts(record.getId());
            log.warn("OTP hash mismatch for credentialId={} (attempt {})",
                    credentialID, record.getFailedAttempts() + 1);
            return false;
        }

        // Mark as used immediately (single-use)
        otpRecordRepository.markUsed(record.getId(), LocalDateTime.now());
        log.info("OTP validated and consumed for credentialId={}", credentialID);
        return true;
    }

    // ---- Private helpers ----

    private String generateOtp() {
        int value = SECURE_RANDOM.nextInt(900000) + 100000; // 100000-999999
        return String.valueOf(value);
    }

    private String hashOtp(String otp) {
        return HashUtil.sha256Hex(otp);
    }
}
