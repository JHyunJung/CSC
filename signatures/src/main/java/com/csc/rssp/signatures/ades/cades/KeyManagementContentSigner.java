package com.csc.rssp.signatures.ades.cades;

import com.csc.rssp.hsm.KeyManagementService;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.operator.ContentSigner;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;

/**
 * SG-100 / SG-003 — Bouncy Castle {@link ContentSigner} adapter that delegates to
 * {@link KeyManagementService#sign(Long, byte[], String)}.
 *
 * Bouncy Castle calls {@link #getOutputStream()} to receive data that needs signing,
 * then calls {@link #getSignature()} to obtain the raw signature bytes.
 */
public class KeyManagementContentSigner implements ContentSigner {

    private final KeyManagementService keyManagementService;
    private final Long credentialId;
    private final String jcaAlgorithm;
    private final ASN1ObjectIdentifier algorithmOid;
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream(4096);

    public KeyManagementContentSigner(KeyManagementService keyManagementService,
                                      Long credentialId,
                                      String jcaAlgorithm,
                                      ASN1ObjectIdentifier algorithmOid) {
        this.keyManagementService = keyManagementService;
        this.credentialId = credentialId;
        this.jcaAlgorithm = jcaAlgorithm;
        this.algorithmOid = algorithmOid;
    }

    @Override
    public org.bouncycastle.asn1.x509.AlgorithmIdentifier getAlgorithmIdentifier() {
        return new org.bouncycastle.asn1.x509.AlgorithmIdentifier(algorithmOid);
    }

    @Override
    public OutputStream getOutputStream() {
        buffer.reset();
        return buffer;
    }

    @Override
    public byte[] getSignature() {
        return keyManagementService.sign(credentialId, buffer.toByteArray(), jcaAlgorithm);
    }
}
