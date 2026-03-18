package com.csc.rssp.signatures;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.xades.XadesSignatureBuilder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@DisplayName("XadesSignatureBuilder Tests")
class XadesSignatureBuilderTest {

    private static KeyPair rsaKeyPair;
    private static byte[] signingCertDer;

    private KeyManagementService mockKms;
    private XadesSignatureBuilder builder;

    @BeforeAll
    static void generateKeyMaterial() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", "BC");
        gen.initialize(2048, new SecureRandom());
        rsaKeyPair = gen.generateKeyPair();

        X500Name dn = new X500Name("CN=Test XAdES,O=Test,C=KR");
        var certBuilder = new JcaX509v3CertificateBuilder(
                dn, BigInteger.ONE,
                new Date(System.currentTimeMillis() - 60_000),
                new Date(System.currentTimeMillis() + 365L * 24 * 3600 * 1000),
                dn, rsaKeyPair.getPublic());

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC").build(rsaKeyPair.getPrivate());

        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider("BC").getCertificate(certBuilder.build(signer));
        signingCertDer = cert.getEncoded();
    }

    @BeforeEach
    void setUp() {
        mockKms = mock(KeyManagementService.class);
        builder = new XadesSignatureBuilder(mockKms);

        // The XadesKmsProvider will register a custom provider and route through KMS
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
    @DisplayName("Enveloped XAdES should produce valid XML with ds:Signature element")
    void sign_enveloped_containsSignatureElement() throws Exception {
        String xmlContent = "<?xml version=\"1.0\"?><root><data>test</data></root>";
        AdesSignatureRequest request = new AdesSignatureRequest(
                xmlContent.getBytes("UTF-8"), signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ENVELOPED
        );

        byte[] result = builder.sign(request);
        assertThat(result).isNotNull().isNotEmpty();

        // Parse the result as XML
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.parse(new ByteArrayInputStream(result));

        // Must contain a ds:Signature element
        NodeList signatures = doc.getElementsByTagNameNS(
                "http://www.w3.org/2000/09/xmldsig#", "Signature");
        assertThat(signatures.getLength()).isGreaterThan(0);
    }

    @Test
    @DisplayName("XAdES should contain xades:QualifyingProperties element")
    void sign_enveloped_containsQualifyingProperties() throws Exception {
        String xmlContent = "<?xml version=\"1.0\"?><root><data>xades test</data></root>";
        AdesSignatureRequest request = new AdesSignatureRequest(
                xmlContent.getBytes("UTF-8"), signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ENVELOPED
        );

        byte[] result = builder.sign(request);

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(result));

        NodeList qpElements = doc.getElementsByTagNameNS(
                "http://uri.etsi.org/01903/v1.3.2#", "QualifyingProperties");
        assertThat(qpElements.getLength()).isGreaterThan(0);
    }

    @Test
    @DisplayName("Detached XAdES should produce valid XML")
    void sign_detached_producesXml() throws Exception {
        byte[] docBytes = "Plain text document for detached XAdES".getBytes("UTF-8");
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.DETACHED
        );

        byte[] result = builder.sign(request);
        assertThat(result).isNotNull().isNotEmpty();

        // Result should be valid XML
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(result));
        assertThat(doc).isNotNull();
    }
}
