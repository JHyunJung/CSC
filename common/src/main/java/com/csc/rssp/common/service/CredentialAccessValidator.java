package com.csc.rssp.common.service;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Common service for validating credential ownership and status.
 * Extracted from SignHashService and SignDocService to eliminate duplication.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialAccessValidator {

    private final CredentialRepository credentialRepository;

    /**
     * Find credential by ID with KeyStore joined, then validate ownership and key status.
     *
     * @param credentialId        the credential ID from the request
     * @param authenticatedUserId the JWT subject (authenticated user ID)
     * @return the validated Credential entity (with keyStore fetched)
     */
    public Credential validateWithKeyStore(String credentialId, String authenticatedUserId) {
        Credential credential = credentialRepository
                .findByCredentialIdWithKeyStore(credentialId)
                .orElseThrow(() -> CscException.credentialNotFound(credentialId));
        validateOwnershipAndStatus(credential, credentialId, authenticatedUserId);
        return credential;
    }

    /**
     * Find credential by ID with Certificates joined, then validate ownership and key status.
     *
     * @param credentialId        the credential ID from the request
     * @param authenticatedUserId the JWT subject (authenticated user ID)
     * @return the validated Credential entity (with certificates fetched)
     */
    public Credential validateWithCertificates(String credentialId, String authenticatedUserId) {
        Credential credential = credentialRepository
                .findByCredentialIdWithCertificates(credentialId)
                .orElseThrow(() -> CscException.credentialNotFound(credentialId));
        validateOwnershipAndStatus(credential, credentialId, authenticatedUserId);
        return credential;
    }

    private void validateOwnershipAndStatus(Credential credential, String credentialId, String authenticatedUserId) {
        // Prevent horizontal privilege escalation
        if (!credential.getUser().getUserId().equals(authenticatedUserId)) {
            log.warn("Credential access denied: credentialId={}, requestedBy={}, owner={}",
                    credentialId, authenticatedUserId, credential.getUser().getUserId());
            throw CscException.accessDenied(
                    "Credential does not belong to the authenticated user");
        }

        if (!CscConstants.KEY_STATUS_ENABLED.equals(credential.getKeyStatus())) {
            log.warn("Credential key disabled: credentialId={}, keyStatus={}",
                    credentialId, credential.getKeyStatus());
            throw CscException.invalidRequest("Credential key is not enabled: " + credentialId);
        }
    }
}
