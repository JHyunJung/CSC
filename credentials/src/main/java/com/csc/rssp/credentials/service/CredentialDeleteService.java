package com.csc.rssp.credentials.service;

import com.csc.rssp.cert.CertificateService;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.SadTokenRepository;
import com.csc.rssp.credentials.dto.CredentialDeleteRequest;
import com.csc.rssp.hsm.KeyManagementService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * CR-006 — Service for credentials/delete endpoint.
 * Orchestrates: key deletion + certificate revocation + credential removal.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialDeleteService {

    private final CredentialRepository credentialRepository;
    private final KeyManagementService keyManagementService;
    private final CertificateService certificateService;
    private final SadTokenRepository sadTokenRepository;

    @Transactional
    public void deleteCredential(String userId, CredentialDeleteRequest request) {
        // CRED-H2: Unwrap the nested credentialDeletionRequest
        var inner = request.credentialDeletionRequest();

        Credential credential = credentialRepository.findByCredentialId(inner.credentialID())
            .orElseThrow(() -> CscException.credentialNotFound(inner.credentialID()));

        // Verify ownership
        if (!credential.getUser().getUserId().equals(userId)) {
            throw CscException.credentialNotFound(inner.credentialID());
        }

        String credentialID = credential.getCredentialId();
        Long entityId = credential.getId();

        // 1. Revoke all active SAD tokens
        sadTokenRepository.revokeAllForCredential(credentialID);
        log.debug("SAD tokens revoked for credentialId={}", credentialID);

        // CRED-H3: revoke boolean (default true if null)
        boolean revoke = inner.revoke() == null || inner.revoke();

        // CRED-H4: revocationReason is now Integer (CRL reason code) — convert to string
        if (revoke) {
            String revReason = resolveRevocationReason(inner.revocationReason());
            certificateService.revokeCertificate(entityId, revReason);
            log.debug("Certificate revoked for credentialId={}, reason={}", credentialID, revReason);
        }

        // 3. Delete private key
        keyManagementService.deleteKey(entityId);
        log.debug("Key deleted for credentialId={}", credentialID);

        // 4. Delete credential (cascades certificates, key_store, otp_records, sad_tokens)
        credentialRepository.delete(credential);

        log.info("Credential deleted: credentialId={}, userId={}, revoked={}",
            credentialID, userId, revoke);
    }

    /**
     * CRED-H4: Convert integer CRL reason code to reason string per RFC 5280.
     * 0=unspecified, 1=keyCompromise, 3=affiliationChanged, 4=superseded, 5=cessationOfOperation
     */
    private String resolveRevocationReason(Integer reasonCode) {
        if (reasonCode == null) {
            return "cessationOfOperation";
        }
        return switch (reasonCode) {
            case 0 -> "unspecified";
            case 1 -> "keyCompromise";
            case 3 -> "affiliationChanged";
            case 4 -> "superseded";
            case 5 -> "cessationOfOperation";
            default -> "cessationOfOperation";
        };
    }
}
