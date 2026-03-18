package com.csc.rssp.credentials.service;

import com.csc.rssp.common.entity.SadToken;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * CR-008 — SAD validator for use by the signatures module (signHash, signDoc).
 * Exposed as a Spring bean so signatures/signHash can validate and consume SAD tokens
 * without depending on the full credentials service layer.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SadValidator {

    private final SadService sadService;

    /**
     * Validate a SAD token for use with the given credentialID.
     * Does NOT consume a signature — call consumeSignature separately.
     *
     * @param sadValue    the SAD token value
     * @param credentialID the expected credential ID
     * @return the SadToken entity if valid
     * @throws com.csc.rssp.common.error.CscException if invalid/expired
     */
    public SadToken validate(String sadValue, String credentialID) {
        SadToken token = sadService.validateSad(sadValue);

        if (!token.getCredential().getCredentialId().equals(credentialID)) {
            log.warn("SAD credential mismatch: expected={}, actual={}", credentialID, token.getCredential().getCredentialId());
            throw com.csc.rssp.common.error.CscException.invalidSad(
                "SAD token does not match the specified credential");
        }

        log.debug("SAD validated for credentialID={}", credentialID);
        return token;
    }

    /**
     * Validate and consume one signature from the SAD token.
     * Called by signHash/signDoc for each signature operation.
     *
     * @param sadValue    the SAD token value
     * @param credentialID the expected credential ID
     */
    public void validateAndConsume(String sadValue, String credentialID) {
        validate(sadValue, credentialID);
        sadService.consumeSignature(sadValue);
        log.debug("SAD validated and consumed for credentialID={}", credentialID);
    }
}
