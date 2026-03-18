package com.csc.rssp.signatures.ades.xades;

import com.csc.rssp.hsm.KeyManagementService;

import java.security.*;
import java.util.UUID;

/**
 * SG-004 — Custom JCA Security Provider that intercepts Signature operations
 * and delegates them to {@link KeyManagementService}.
 *
 * Registered/unregistered per XAdES signing operation. Thread-local identity (UUID suffix)
 * prevents collisions when multiple signing operations run concurrently.
 */
public class XadesKmsProvider extends Provider {

    private final KeyManagementService keyManagementService;
    private final Long credentialId;
    private final String jcaAlgorithm;
    private final String providerName;

    public XadesKmsProvider(KeyManagementService keyManagementService,
                             Long credentialId,
                             String jcaAlgorithm) {
        super("XadesKMS-" + UUID.randomUUID().toString().substring(0, 8),
                "1.0",
                "XAdES KMS Signature Provider");
        this.keyManagementService = keyManagementService;
        this.credentialId = credentialId;
        this.jcaAlgorithm = jcaAlgorithm;
        this.providerName = getName();

        // Register all required signature algorithms
        put("Signature.SHA256withRSA", KmsSignatureSpi.class.getName());
        put("Signature.SHA384withRSA", KmsSignatureSpi.class.getName());
        put("Signature.SHA512withRSA", KmsSignatureSpi.class.getName());
        put("Signature.SHA256withECDSA", KmsSignatureSpi.class.getName());
        put("Signature.SHA384withECDSA", KmsSignatureSpi.class.getName());
        put("Signature.SHA256withRSAandMGF1", KmsSignatureSpi.class.getName());
    }

    public PrivateKey getKmsPrivateKey(String algorithm) {
        return new KmsPrivateKey(keyManagementService, credentialId, algorithm);
    }

    /**
     * Pseudo-PrivateKey carrying KMS context.
     */
    public static class KmsPrivateKey implements PrivateKey {
        private final KeyManagementService kms;
        private final Long credentialId;
        private final String algorithm;

        KmsPrivateKey(KeyManagementService kms, Long credentialId, String algorithm) {
            this.kms = kms;
            this.credentialId = credentialId;
            this.algorithm = algorithm;
        }

        @Override
        public String getAlgorithm() {
            return algorithm.contains("ECDSA") ? "EC" : "RSA";
        }

        @Override
        public String getFormat() { return "PKCS#8"; }

        @Override
        public byte[] getEncoded() {
            throw new UnsupportedOperationException("KmsPrivateKey does not expose raw bytes");
        }

        KeyManagementService getKms() { return kms; }
        Long getCredentialId() { return credentialId; }
        String getJcaAlgorithm() { return algorithm; }
    }

    /**
     * SignatureSpi that intercepts sign() and delegates to KMS.
     */
    public static class KmsSignatureSpi extends SignatureSpi {

        private KmsPrivateKey kmsKey;
        private java.io.ByteArrayOutputStream buffer;

        @Override
        protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
            if (!(privateKey instanceof KmsPrivateKey)) {
                throw new InvalidKeyException("Expected KmsPrivateKey, got: "
                        + privateKey.getClass().getName());
            }
            this.kmsKey = (KmsPrivateKey) privateKey;
            this.buffer = new java.io.ByteArrayOutputStream(4096);
        }

        @Override
        protected void engineInitSign(PrivateKey privateKey, SecureRandom random)
                throws InvalidKeyException {
            engineInitSign(privateKey);
        }

        @Override
        protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
            throw new InvalidKeyException("KmsSignatureSpi does not support verify");
        }

        @Override
        protected void engineUpdate(byte b) {
            buffer.write(b);
        }

        @Override
        protected void engineUpdate(byte[] b, int off, int len) {
            buffer.write(b, off, len);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            try {
                byte[] data = buffer.toByteArray();
                return kmsKey.getKms().sign(kmsKey.getCredentialId(), data, kmsKey.getJcaAlgorithm());
            } catch (Exception e) {
                throw new SignatureException("KMS signing failed: " + e.getMessage(), e);
            }
        }

        @Override
        protected boolean engineVerify(byte[] sigBytes) throws SignatureException {
            throw new SignatureException("KmsSignatureSpi does not support verify");
        }

        @Override
        @Deprecated
        protected void engineSetParameter(String param, Object value) {
            // no-op
        }

        @Override
        @Deprecated
        protected Object engineGetParameter(String param) {
            return null;
        }
    }
}
