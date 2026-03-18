package com.csc.rssp.signatures.ades;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;

import java.util.List;

/**
 * SG-100 — Input record for all AdES format builders.
 * Carries everything needed to produce a signed document or detached signature.
 */
public record AdesSignatureRequest(
        byte[] documentBytes,
        byte[] signingCertificateDer,
        List<byte[]> certificateChainDer,
        Long credentialId,
        String signAlgorithm,
        String signatureQualifier,
        String conformanceLevel,
        SignedEnvelopeProperty signedEnvelopeProperty
) {}
