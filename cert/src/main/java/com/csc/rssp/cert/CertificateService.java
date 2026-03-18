package com.csc.rssp.cert;

import com.csc.rssp.common.entity.Certificate;

import java.util.List;

/**
 * CR-002 — Strategy interface for X.509 certificate operations.
 * v1 implementation uses a self-signed CA (Bouncy Castle).
 * Future: integrate with an external CA or HSM-backed CA.
 */
public interface CertificateService {

    /**
     * Issue a new end-entity certificate for the given request.
     *
     * @param request certificate request containing userId, credentialId, algorithm, and DER public key
     * @return the persisted Certificate entity
     */
    Certificate issueCertificate(CertificateRequest request);

    /**
     * Revoke the certificate associated with the given credential.
     *
     * @param credentialId the credential entity ID
     * @param reason       revocation reason string (e.g. "keyCompromise", "cessationOfOperation")
     */
    void revokeCertificate(Long credentialId, String reason);

    /**
     * Retrieve the certificate chain for a credential, ordered:
     * [0] end-entity, [1] intermediate (if any), [2] root.
     *
     * @param credentialId the credential entity ID
     * @return ordered list of Certificate entities
     */
    List<Certificate> getCertificateChain(Long credentialId);
}
