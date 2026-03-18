package com.csc.rssp.hsm;

import java.security.PublicKey;

/**
 * CR-001 — Strategy pattern abstraction for key management.
 * Decouples the credential layer from the underlying key storage (software or HSM).
 * All implementors must:
 *  - Encrypt private keys at rest (AES-256-GCM)
 *  - Never log private key material
 *  - Use SecureRandom for all randomness
 *
 * Future: PKCS11KeyManagementService will implement this interface for HSM support.
 */
public interface KeyManagementService {

    /**
     * Generate a new key pair and persist the encrypted private key.
     *
     * @param algorithm RSA or EC
     * @param keySizeOrCurveParam for RSA: key size in bits (2048/3072/4096);
     *                            for EC: curve identifier (256=P-256, 384=P-384, 521=P-521)
     * @param credentialId the credential entity ID to bind the key to
     * @return DER-encoded public key bytes
     */
    byte[] generateKeyPair(KeyAlgorithm algorithm, int keySizeOrCurveParam, Long credentialId);

    /**
     * Sign data using the private key associated with the given credential.
     *
     * @param credentialId the credential entity ID
     * @param data         the raw data to sign
     * @param signAlgorithm JCA algorithm name (e.g. "SHA256withRSA", "SHA256withECDSA")
     * @return signature bytes
     */
    byte[] sign(Long credentialId, byte[] data, String signAlgorithm);

    /**
     * Retrieve the public key for the given credential.
     *
     * @param credentialId the credential entity ID
     * @return the PublicKey object
     */
    PublicKey getPublicKey(Long credentialId);

    /**
     * Delete the private key associated with the given credential.
     * After this call the key cannot be recovered.
     *
     * @param credentialId the credential entity ID
     */
    void deleteKey(Long credentialId);
}
