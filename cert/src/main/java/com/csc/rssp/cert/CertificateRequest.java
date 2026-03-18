package com.csc.rssp.cert;

/**
 * CR-002 — Request object for issuing a new X.509 certificate.
 */
public record CertificateRequest(
        String userId,
        Long credentialId,
        String keyAlgorithm,
        byte[] publicKeyDer
) {}
