package com.csc.rssp.signatures;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.jades.JadesSignatureBuilder;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * QA-004 — JAdES signature builder tests.
 * The builder produces JWS JSON Serialization format (ETSI TS 119 182-1 ADES-H1/ADES-M1),
 * NOT JWS Compact Serialization. Tests validate the JSON Serialization structure.
 */
@DisplayName("JadesSignatureBuilder Tests")
class JadesSignatureBuilderTest {

    private static KeyPair rsaKeyPair;
    private static byte[] signingCertDer;

    private KeyManagementService mockKms;
    private JadesSignatureBuilder builder;
    private ObjectMapper objectMapper;

    @BeforeAll
    static void generateKeyMaterial() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", "BC");
        gen.initialize(2048, new SecureRandom());
        rsaKeyPair = gen.generateKeyPair();

        X500Name dn = new X500Name("CN=Test JAdES,O=Test,C=KR");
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
        objectMapper = new ObjectMapper();
        builder = new JadesSignatureBuilder(mockKms, objectMapper);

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
     * JAdES builder produces JWS JSON Serialization format (ETSI TS 119 182-1 ADES-H1).
     * Output structure: { "payload": "...", "signatures": [{ "protected": "...", "header": {...}, "signature": "..." }] }
     */
    @Test
    @DisplayName("Should produce JWS JSON Serialization format with payload and signatures array")
    void sign_attached_producesJwsJsonSerialization() throws Exception {
        byte[] docBytes = "Hello JAdES!".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);
        String jwsJson = new String(result, "UTF-8");

        // Must be valid JSON
        JsonNode root = objectMapper.readTree(jwsJson);
        assertThat(root.isObject()).isTrue();

        // Must have "payload" field
        assertThat(root.has("payload")).isTrue();
        assertThat(root.get("payload").asText()).isNotBlank();

        // Must have "signatures" array with at least one entry
        assertThat(root.has("signatures")).isTrue();
        assertThat(root.get("signatures").isArray()).isTrue();
        assertThat(root.get("signatures").size()).isGreaterThanOrEqualTo(1);

        // Each signature entry must have protected, header, signature
        JsonNode sigEntry = root.get("signatures").get(0);
        assertThat(sigEntry.has("protected")).isTrue();
        assertThat(sigEntry.has("header")).isTrue();
        assertThat(sigEntry.has("signature")).isTrue();
    }

    @Test
    @DisplayName("JWS protected header should contain alg and x5c (base64url decoded)")
    void sign_headerContainsRequiredClaims() throws Exception {
        byte[] docBytes = "Test document".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);
        String jwsJson = new String(result, "UTF-8");
        JsonNode root = objectMapper.readTree(jwsJson);

        // Decode the protected header from the signatures array
        String encodedProtectedHeader = root.get("signatures").get(0).get("protected").asText();
        String headerJson = new String(Base64.getUrlDecoder().decode(encodedProtectedHeader));
        JsonNode header = objectMapper.readTree(headerJson);

        assertThat(header.has("alg")).isTrue();
        assertThat(header.get("alg").asText()).isEqualTo("RS256");
        assertThat(header.has("x5c")).isTrue();
        assertThat(header.get("x5c").isArray()).isTrue();
    }

    @Test
    @DisplayName("JWS detached should have empty payload field in JSON Serialization")
    void sign_detached_emptyPayload() throws Exception {
        byte[] docBytes = "Detached JAdES".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.DETACHED
        );

        byte[] result = builder.sign(request);
        String jwsJson = new String(result, "UTF-8");
        JsonNode root = objectMapper.readTree(jwsJson);

        // For detached, payload must be empty string (RFC 7515 §7.2.6)
        assertThat(root.has("payload")).isTrue();
        assertThat(root.get("payload").asText()).isEmpty();
    }

    @Test
    @DisplayName("JWS unprotected header etsiU should contain sigT (signing time)")
    void sign_etsiUContainsSigningTime() throws Exception {
        byte[] docBytes = "Test etsiU".getBytes();
        AdesSignatureRequest request = new AdesSignatureRequest(
                docBytes, signingCertDer, List.of(signingCertDer),
                1L, "SHA256withRSA", null, "AdES-B-B", SignedEnvelopeProperty.ATTACHED
        );

        byte[] result = builder.sign(request);
        String jwsJson = new String(result, "UTF-8");
        JsonNode root = objectMapper.readTree(jwsJson);

        // etsiU is in the unprotected header per ETSI TS 119 182-1 ADES-M1
        JsonNode unprotectedHeader = root.get("signatures").get(0).get("header");
        assertThat(unprotectedHeader.has("etsiU")).isTrue();

        JsonNode etsiU = unprotectedHeader.get("etsiU");
        assertThat(etsiU.isArray()).isTrue();
        boolean hasSigT = false;
        for (JsonNode node : etsiU) {
            if (node.has("sigT")) { hasSigT = true; break; }
        }
        assertThat(hasSigT).isTrue();
    }
}
