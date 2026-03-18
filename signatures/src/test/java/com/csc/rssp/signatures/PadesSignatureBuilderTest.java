package com.csc.rssp.signatures;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.cades.CadesSignatureBuilder;
import com.csc.rssp.signatures.ades.pades.PadesSignatureBuilder;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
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

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@DisplayName("PadesSignatureBuilder Tests")
class PadesSignatureBuilderTest {

    private static KeyPair rsaKeyPair;
    private static byte[] signingCertDer;

    private KeyManagementService mockKms;
    private PadesSignatureBuilder builder;

    @BeforeAll
    static void generateKeyMaterial() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", "BC");
        gen.initialize(2048, new SecureRandom());
        rsaKeyPair = gen.generateKeyPair();

        X500Name dn = new X500Name("CN=Test PAdES,O=Test,C=KR");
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
        CadesSignatureBuilder cadesBuilder = new CadesSignatureBuilder(mockKms);
        builder = new PadesSignatureBuilder(cadesBuilder);

        when(mockKms.sign(any(), any(), eq("SHA256withRSA")))
                .thenAnswer(invocation -> {
                    byte[] data = invocation.getArgument(1);
                    Signature s = Signature.getInstance("SHA256withRSA", "BC");
                    s.initSign(rsaKeyPair.getPrivate());
                    s.update(data);
                    return s.sign();
                });
    }

    /**
     * Create a minimal valid PDF document for testing.
     */
    private byte[] createMinimalPdf() throws Exception {
        PDDocument doc = new PDDocument();
        doc.addPage(new PDPage());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        doc.save(out);
        doc.close();
        return out.toByteArray();
    }

    @Test
    @DisplayName("Signed PDF should be parseable by PDFBox")
    void sign_producesValidPdf() throws Exception {
        byte[] pdfBytes = createMinimalPdf();
        AdesSignatureRequest request = new AdesSignatureRequest(
                pdfBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);
        assertThat(result).isNotNull().isNotEmpty();

        // The result should be a valid PDF
        PDDocument signedDoc = Loader.loadPDF(result);
        assertThat(signedDoc).isNotNull();
        signedDoc.close();
    }

    @Test
    @DisplayName("Signed PDF should contain a signature dictionary")
    void sign_pdfContainsSignatureDictionary() throws Exception {
        byte[] pdfBytes = createMinimalPdf();
        AdesSignatureRequest request = new AdesSignatureRequest(
                pdfBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);

        PDDocument signedDoc = Loader.loadPDF(result);
        try {
            // AcroForm should exist and have a signature field
            assertThat(signedDoc.getDocumentCatalog().getAcroForm()).isNotNull();
            List<PDSignature> signatures = signedDoc.getSignatureDictionaries();
            assertThat(signatures).isNotEmpty();
        } finally {
            signedDoc.close();
        }
    }

    @Test
    @DisplayName("Signed PDF signature should have correct filter")
    void sign_signatureHasCorrectFilter() throws Exception {
        byte[] pdfBytes = createMinimalPdf();
        AdesSignatureRequest request = new AdesSignatureRequest(
                pdfBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);

        PDDocument signedDoc = Loader.loadPDF(result);
        try {
            List<PDSignature> signatures = signedDoc.getSignatureDictionaries();
            assertThat(signatures).isNotEmpty();
            PDSignature sig = signatures.get(0);
            // Filter should be Adobe.PPKLite
            assertThat(sig.getFilter()).isEqualTo("Adobe.PPKLite");
        } finally {
            signedDoc.close();
        }
    }
}
