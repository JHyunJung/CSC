package com.csc.rssp.credentials.service;

import com.csc.rssp.common.dto.credentials.CredentialsAuthorizeRequest;
import com.csc.rssp.common.dto.credentials.CredentialsAuthorizeResponse;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

/**
 * CR-007 — Credential authorization service.
 * Flow: validate PIN -> validate OTP (if explicit+otp mode) -> issue SAD
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialAuthorizeService {

    private static final int MAX_PIN_ATTEMPTS = 5;
    private static final long PIN_LOCK_DURATION_MINUTES = 15;
    private static final int SAD_EXPIRY_SECONDS = 300;

    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final OtpService otpService;
    private final SadService sadService;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public CredentialsAuthorizeResponse authorize(String userId, CredentialsAuthorizeRequest request) {
        log.debug("Authorizing credentialId={}, userId={}", request.credentialID(), userId);

        User user = userRepository.findByUserId(userId)
            .orElseThrow(() -> CscException.unauthorized("User not found"));

        Credential credential = credentialRepository.findByCredentialId(request.credentialID())
            .orElseThrow(() -> CscException.credentialNotFound(request.credentialID()));

        // Verify ownership
        if (!credential.getUser().getUserId().equals(userId)) {
            throw CscException.credentialNotFound(request.credentialID());
        }

        // 1. Validate PIN (CRED-C3: use extractPin() from authData)
        validatePin(credential, request.extractPin());

        // 2. Validate OTP if the credential uses explicit mode with OTP (CRED-C3: use extractOtp())
        if (requiresOtp(credential)) {
            validateOtp(credential, request.extractOtp());
        }

        // 3. numSignatures is REQUIRED (CRED-H7)
        if (request.numSignatures() == null) {
            throw CscException.invalidRequest("numSignatures is required");
        }
        int numSignatures = request.numSignatures();
        if (numSignatures < 1) {
            throw CscException.invalidRequest("numSignatures must be at least 1");
        }

        // 4. Validate numSignatures does not exceed multisign limit (CRED-H8)
        if (numSignatures > credential.getMultisign()) {
            throw CscException.invalidRequest("numSignatures exceeds multisign limit");
        }

        // 5. Issue SAD (SCAL1 for v1)
        String sadValue = sadService.issueSad(credential, user, numSignatures);

        log.info("Authorization successful for credentialId={}, userId={}, numSignatures={}",
            request.credentialID(), userId, numSignatures);

        // 6. Return SAD with expiresIn (CRED-M5)
        return new CredentialsAuthorizeResponse(sadValue, SAD_EXPIRY_SECONDS);
    }

    private void validatePin(Credential credential, String pin) {
        // CRED-H9: use invalidAuthenticationData (error code "invalid_authentication_data", HTTP 400)
        if (pin == null || pin.isBlank()) {
            throw CscException.invalidAuthenticationData("PIN is required for explicit authorization");
        }
        if (credential.getPinHash() == null) {
            throw CscException.invalidAuthenticationData("No PIN configured for this credential");
        }

        // Check if credential PIN is locked (CRED-H10: HTTP 400 via invalidRequest)
        if (credential.getPinLockedUntil() != null
                && LocalDateTime.now().isBefore(credential.getPinLockedUntil())) {
            throw CscException.invalidRequest(
                "Credential is temporarily locked due to too many failed PIN attempts");
        }

        if (!passwordEncoder.matches(pin, credential.getPinHash())) {
            credential.setPinFailedAttempts(credential.getPinFailedAttempts() + 1);
            log.warn("PIN validation failed for credentialId={} (attempt {})",
                credential.getCredentialId(), credential.getPinFailedAttempts());

            // Lock credential after MAX_PIN_ATTEMPTS consecutive failures
            if (credential.getPinFailedAttempts() >= MAX_PIN_ATTEMPTS) {
                credential.setPinLockedUntil(
                    LocalDateTime.now().plusMinutes(PIN_LOCK_DURATION_MINUTES));
                log.warn("Credential PIN locked for credentialId={}", credential.getCredentialId());
            }
            credentialRepository.save(credential);

            // CRED-H9: use invalidAuthenticationData
            throw CscException.invalidAuthenticationData("Invalid PIN");
        }

        // Successful PIN — reset failed attempts
        log.debug("PIN validated for credentialId={}", credential.getCredentialId());
        if (credential.getPinFailedAttempts() > 0) {
            credential.setPinFailedAttempts(0);
            credential.setPinLockedUntil(null);
            credentialRepository.save(credential);
        }
    }

    private void validateOtp(Credential credential, String otp) {
        // CRED-H9: use invalidAuthenticationData (error code "invalid_authentication_data", HTTP 400)
        if (otp == null || otp.isBlank()) {
            throw CscException.invalidAuthenticationData("OTP is required for explicit authorization");
        }
        boolean valid = otpService.validateAndConsumeOtp(credential.getCredentialId(), otp);
        if (valid) {
            log.debug("OTP validated for credentialId={}", credential.getCredentialId());
        }
        if (!valid) {
            log.warn("OTP validation failed for credentialId={}", credential.getCredentialId());
            throw CscException.invalidAuthenticationData("Invalid or expired OTP");
        }
    }

    private boolean requiresOtp(Credential credential) {
        // If the auth expression contains "OTP", require it
        String expression = credential.getAuthExpression();
        return expression != null && expression.toUpperCase().contains("OTP");
    }
}
