package com.csc.rssp.signatures;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.cades.CadesSignatureBuilder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@DisplayName("CadesSignatureBuilder Tests")
class CadesSignatureBuilderTest {

    private static KeyPair rsaKeyPair;
    private static X509Certificate signingCert;
    private static byte[] signingCertDer;

    private KeyManagementService mockKms;
    private CadesSignatureBuilder builder;

    @BeforeAll
    static void generateKeyMaterial() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", "BC");
        gen.initialize(2048, new SecureRandom());
        rsaKeyPair = gen.generateKeyPair();

        // Self-signed certificate
        X500Name dn = new X500Name("CN=Test Signer,O=Test,C=KR");
        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                dn,
                BigInteger.ONE,
                new Date(System.currentTimeMillis() - 60_000),
                new Date(System.currentTimeMillis() + 365L * 24 * 3600 * 1000),
                dn,
                rsaKeyPair.getPublic()
        );

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC")
                .build(rsaKeyPair.getPrivate());

        signingCert = new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(certBuilder.build(signer));
        signingCertDer = signingCert.getEncoded();
    }

    @BeforeEach
    void setUp() {
        mockKms = mock(KeyManagementService.class);
        builder = new CadesSignatureBuilder(mockKms);

        // Mock sign: use real RSA signing
        when(mockKms.sign(any(), any(), eq("SHA256withRSA")))
                .thenAnswer(invocation -> {
                    byte[] data = invocation.getArgument(1);
                    Signature s = Signature.getInstance("SHA256withRSA", "BC");
                    s.initSign(rsaKeyPair.getPrivate());
                    s.update(data);
                    return s.sign();
                });
    }

    @Test
    @DisplayName("Should produce valid detached CMS SignedData")
    void sign_detached_producesValidCms() throws Exception {
        byte[] docBytes = "Hello CAdES detached".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.DETACHED
        );

        byte[] result = builder.sign(request);

        assertThat(result).isNotNull().isNotEmpty();

        // Parse and verify it's valid CMS
        CMSSignedData signedData = new CMSSignedData(result);
        assertThat(signedData.getSignerInfos().size()).isEqualTo(1);
        // Detached: no encapsulated content
        assertThat(signedData.getSignedContent()).isNull();
    }

    @Test
    @DisplayName("Should produce valid attached (enveloping) CMS SignedData")
    void sign_attached_encapsulatesDocument() throws Exception {
        byte[] docBytes = "Hello CAdES attached".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);

        assertThat(result).isNotNull().isNotEmpty();

        CMSSignedData signedData = new CMSSignedData(result);
        assertThat(signedData.getSignerInfos().size()).isEqualTo(1);
        // Attached: content is encapsulated
        assertThat(signedData.getSignedContent()).isNotNull();
    }

    @Test
    @DisplayName("CMS should contain signing certificate")
    void sign_resultContainsSigningCert() throws Exception {
        byte[] docBytes = "Hello CAdES cert test".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.DETACHED
        );

        byte[] result = builder.sign(request);
        CMSSignedData signedData = new CMSSignedData(result);

        // Certificate store should contain the signing cert
        assertThat(signedData.getCertificates().getMatches(null)).isNotEmpty();
    }

    @Test
    @DisplayName("SignedAttributes should contain ESSCertIDv2 (id-aa-signingCertificateV2)")
    void sign_containsEssCertIdV2() throws Exception {
        byte[] docBytes = "Hello CAdES ess test".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.DETACHED
        );

        byte[] result = builder.sign(request);
        CMSSignedData signedData = new CMSSignedData(result);

        var signerInfos = signedData.getSignerInfos().getSigners();
        assertThat(signerInfos).hasSize(1);

        var signerInfo = signerInfos.iterator().next();
        var signedAttrs = signerInfo.getSignedAttributes();

        // id-aa-signingCertificateV2 = 1.2.840.113549.1.9.16.2.47
        assertThat(signedAttrs.get(
                new org.bouncycastle.asn1.ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.47")))
                .isNotNull();
    }
}
