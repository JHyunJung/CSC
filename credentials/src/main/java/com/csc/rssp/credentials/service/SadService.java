package com.csc.rssp.credentials.service;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.SadToken;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.SadTokenRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.csc.rssp.common.util.HashUtil;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;

/**
 * CR-008 — SAD (Signature Activation Data) generation, validation, and lifecycle management.
 * SAD: 32 random bytes encoded as Base64url, stored in sad_tokens table.
 * - Expiry: 5 minutes default
 * - Counter: numSignatures decremented per signHash call
 * - Single-use per signature: counter reaches 0 marks token as used
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SadService {

    private static final int SAD_EXPIRY_SECONDS = 300; // 5 minutes
    private static final int SAD_BYTE_LENGTH = 32;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final String REDACTED = "[REDACTED]";

    private final SadTokenRepository sadTokenRepository;
    private final ObjectMapper objectMapper;

    /**
     * Issue a new SAD token for SCAL1 (PIN + OTP, no hash binding).
     */
    @Transactional
    public String issueSad(Credential credential, User user, int numSignatures) {
        return issueSadInternal(credential, user, numSignatures, 1, null, null);
    }

    /**
     * Issue a new SAD token for SCAL2 (PIN + OTP + hash binding).
     */
    @Transactional
    public String issueSadScal2(Credential credential, User user, int numSignatures,
                                 List<String> hashes, String hashAlgorithmOid) {
        return issueSadInternal(credential, user, numSignatures, 2, hashes, hashAlgorithmOid);
    }

    /**
     * Validate a SAD token. Returns the SadToken entity if valid.
     */
    @Transactional(readOnly = true)
    public SadToken validateSad(String sadValue) {
        String sadHash = hashSad(sadValue);
        SadToken token = sadTokenRepository.findBySadHash(sadHash)
            .orElseThrow(() -> {
                log.warn("SAD token not found");
                return CscException.invalidSad("SAD token not found");
            });

        if (token.isExpired()) {
            log.warn("SAD token expired for credentialId={}", token.getCredential().getCredentialId());
            throw CscException.sadExpired();
        }
        if (!token.isValid()) {
            log.warn("SAD token invalid for credentialId={}", token.getCredential().getCredentialId());
            throw CscException.invalidSad("SAD token is no longer valid");
        }
        return token;
    }

    /**
     * Consume one signature from the SAD counter.
     * Throws if the SAD is invalid or exhausted.
     */
    @Transactional
    public void consumeSignature(String sadValue) {
        String sadHash = hashSad(sadValue);
        SadToken token = sadTokenRepository.findBySadHash(sadHash)
            .orElseThrow(() -> CscException.invalidSad("SAD token not found"));

        if (!token.isValid()) {
            if (token.isExpired()) {
                throw CscException.sadExpired();
            }
            throw CscException.invalidSad("SAD token is exhausted or revoked");
        }

        int updated = sadTokenRepository.consumeSignature(token.getId());
        if (updated == 0) {
            log.warn("SAD signature count exhausted for tokenId={}", token.getId());
            throw CscException.invalidSad("SAD token signature count exhausted");
        }
        log.debug("SAD signature consumed, remaining: {}", token.getNumSignatures() - 1);
    }

    // ---- Private helpers ----

    private String issueSadInternal(Credential credential, User user, int numSignatures,
                                     int scalLevel, List<String> hashes, String hashAlgorithmOid) {
        // Generate 32 random bytes → Base64url
        byte[] randomBytes = new byte[SAD_BYTE_LENGTH];
        SECURE_RANDOM.nextBytes(randomBytes);
        String sadValue = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
        String sadHash = hashSad(sadValue);

        String boundHashesJson = null;
        if (hashes != null && !hashes.isEmpty()) {
            try {
                boundHashesJson = objectMapper.writeValueAsString(hashes);
            } catch (JsonProcessingException e) {
                throw CscException.serverError("Failed to serialize hashes");
            }
        }

        SadToken token = new SadToken();
        token.setSadValue(REDACTED);  // Never store plaintext — lookup via sadHash only
        token.setSadHash(sadHash);
        token.setCredential(credential);
        token.setUser(user);
        token.setNumSignatures(numSignatures);
        token.setTotalSignatures(numSignatures);
        token.setScalLevel(scalLevel);
        token.setHashAlgorithmOid(hashAlgorithmOid);
        token.setBoundHashesJson(boundHashesJson);
        token.setExpiresAt(LocalDateTime.now().plusSeconds(SAD_EXPIRY_SECONDS));

        sadTokenRepository.save(token);
        log.info("SAD issued for credentialId={}, numSignatures={}, scalLevel={}",
            credential.getCredentialId(), numSignatures, scalLevel);

        return sadValue;
    }

    private String hashSad(String sadValue) {
        return HashUtil.sha256Hex(sadValue);
    }
}
