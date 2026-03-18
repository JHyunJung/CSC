package com.csc.rssp.signatures.ades.xades;

import com.csc.rssp.hsm.KeyManagementService;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;

/**
 * SG-004 — Pseudo-PrivateKey that delegates signing to {@link KeyManagementService}.
 *
 * The Java XML-DSIG API requires a {@link PrivateKey} passed to {@link javax.xml.crypto.dsig.dom.DOMSignContext}.
 * Internally, javax.xml.crypto uses the key's algorithm to select a JCA {@link java.security.Signature}
 * and calls initSign(privateKey). We override this by providing a custom provider
 * that intercepts those calls.
 *
 * In this implementation we use a simpler approach: the DOMSignContext accepts a KeySelector.
 * However, the standard path requires a real PrivateKey for the internal Signature engine.
 *
 * To avoid needing real PrivateKey bytes at this layer, we register a custom Security Provider
 * that intercepts the Signature.initSign + sign sequence and routes it through KeyManagementService.
 *
 * For v1 simplicity, we use a different strategy: export the JCA key via KeyManagementService
 * and pass it as a standard PrivateKey. The SoftwareKeyManagementService decrypts and returns it.
 * XadesPrivateKeyDelegate acts as a marker PrivateKey that carries the needed metadata.
 */
public class XadesPrivateKeyDelegate implements PrivateKey {

    private final KeyManagementService keyManagementService;
    private final Long credentialId;
    private final String jcaAlgorithm;
    private final X509Certificate signingCert;

    public XadesPrivateKeyDelegate(KeyManagementService keyManagementService,
                                    Long credentialId,
                                    String jcaAlgorithm,
                                    X509Certificate signingCert) {
        this.keyManagementService = keyManagementService;
        this.credentialId = credentialId;
        this.jcaAlgorithm = jcaAlgorithm;
        this.signingCert = signingCert;
    }

    @Override
    public String getAlgorithm() {
        // Return the base algorithm family (RSA or EC)
        if (jcaAlgorithm.contains("ECDSA")) {
            return "EC";
        }
        return "RSA";
    }

    @Override
    public String getFormat() {
        return "PKCS#8";
    }

    @Override
    public byte[] getEncoded() {
        // Not available — this key is a delegate only
        throw new UnsupportedOperationException(
                "XadesPrivateKeyDelegate does not expose encoded key material");
    }

    public KeyManagementService getKeyManagementService() {
        return keyManagementService;
    }

    public Long getCredentialId() {
        return credentialId;
    }

    public String getJcaAlgorithm() {
        return jcaAlgorithm;
    }

    public X509Certificate getSigningCert() {
        return signingCert;
    }
}
