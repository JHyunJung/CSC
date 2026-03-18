package com.csc.rssp.cert;

import com.csc.rssp.common.entity.Certificate;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.repository.CertificateRepository;
import com.csc.rssp.common.repository.CredentialRepository;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.ByteArrayInputStream;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("SelfSignedCertificateService Tests")
class SelfSignedCertificateServiceTest {

    @Mock
    private CertificateRepository certificateRepository;

    @Mock
    private CredentialRepository credentialRepository;

    @Mock
    private CertificateProperties certificateProperties;

    private CaKeyPair caKeyPair;

    @InjectMocks
    private SelfSignedCertificateService service;

    private Credential testCredential;

    @BeforeAll
    static void registerBc() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @BeforeEach
    void setUp() {
        lenient().when(certificateProperties.buildSubjectDn(any())).thenAnswer(inv -> {
            String userId = inv.getArgument(0);
            return "CN=" + userId + ",O=CSC RSSP,C=KR";
        });
        lenient().when(certificateProperties.buildCaSubjectDn()).thenReturn("CN=CSC RSSP Root CA,O=CSC RSSP,C=KR");

        caKeyPair = new CaKeyPair(certificateProperties);
        caKeyPair.init();

        // Re-inject caKeyPair into service (field injection via reflection)
        try {
            java.lang.reflect.Field field = SelfSignedCertificateService.class.getDeclaredField("caKeyPair");
            field.setAccessible(true);
            field.set(service, caKeyPair);
        } catch (Exception e) {
            throw new RuntimeException("Failed to inject caKeyPair", e);
        }

        User user = new User();
        user.setUserId("testUser");
        user.setEmail("test@example.com");

        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId("cred-001");
        testCredential.setUser(user);
    }

    @Test
    @DisplayName("Should issue a valid X.509 certificate with RSA key")
    void issueCertificate_rsa_producesValidCertificate() throws Exception {
        // Generate RSA key pair for test subject
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        gen.initialize(2048, new SecureRandom());
        KeyPair kp = gen.generateKeyPair();
        byte[] publicKeyDer = kp.getPublic().getEncoded();

        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        ArgumentCaptor<Certificate> certCaptor = ArgumentCaptor.forClass(Certificate.class);
        when(certificateRepository.save(certCaptor.capture())).thenAnswer(inv -> inv.getArgument(0));

        CertificateRequest request = new CertificateRequest("testUser", 1L, "RSA", publicKeyDer);
        Certificate result = service.issueCertificate(request);

        // Verify stored entity
        Certificate saved = certCaptor.getValue();
        assertThat(saved.getCertStatus()).isEqualTo("valid");
        assertThat(saved.getCertOrder()).isEqualTo(0);
        assertThat(saved.getSubjectDn()).contains("testUser");
        assertThat(saved.getSubjectDn()).contains("CSC RSSP");
        assertThat(saved.getSerialNumber()).isNotBlank();
        assertThat(saved.getCertDer()).isNotNull().isNotEmpty();
        assertThat(saved.getCertSha256()).hasSize(64); // SHA-256 hex = 64 chars

        // Verify DER is parseable as a valid X.509 certificate
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate x509 = (X509Certificate) cf.generateCertificate(
            new ByteArrayInputStream(saved.getCertDer()));

        assertThat(x509).isNotNull();
        assertThat(x509.getSubjectX500Principal().getName()).contains("testUser");
        assertThat(x509.getPublicKey().getEncoded()).isEqualTo(publicKeyDer);

        // Verify extensions
        // BasicConstraints: not a CA
        assertThat(x509.getBasicConstraints()).isEqualTo(-1); // -1 means not a CA

        // KeyUsage: digitalSignature bit
        boolean[] keyUsage = x509.getKeyUsage();
        assertThat(keyUsage).isNotNull();
        assertThat(keyUsage[0]).isTrue(); // digitalSignature
    }

    @Test
    @DisplayName("Should issue certificate with EC key")
    void issueCertificate_ec_producesValidCertificate() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        gen.initialize(new java.security.spec.ECGenParameterSpec("prime256v1"), new SecureRandom());
        KeyPair kp = gen.generateKeyPair();

        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));
        when(certificateRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        CertificateRequest request = new CertificateRequest("testUser", 1L, "EC", kp.getPublic().getEncoded());
        Certificate result = service.issueCertificate(request);

        assertThat(result).isNotNull();
        assertThat(result.getCertDer()).isNotEmpty();

        // Verify DER is parseable
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate x509 = (X509Certificate) cf.generateCertificate(
            new ByteArrayInputStream(result.getCertDer()));
        assertThat(x509.getPublicKey().getAlgorithm()).isEqualTo("EC");
    }

    @Test
    @DisplayName("Should revoke certificate - sets status to revoked")
    void revokeCertificate_setsRevokedStatus() {
        Certificate cert = new Certificate();
        cert.setCertStatus("valid");

        when(certificateRepository.findByCredential_IdOrderByCertOrderAsc(1L))
            .thenReturn(java.util.List.of(cert));
        when(certificateRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        service.revokeCertificate(1L, "keyCompromise");

        assertThat(cert.getCertStatus()).isEqualTo("revoked");
        assertThat(cert.getRevocationReason()).isEqualTo("keyCompromise");
        assertThat(cert.getRevokedAt()).isNotNull();
    }

    @Test
    @DisplayName("Should not re-revoke already revoked certificate")
    void revokeCertificate_alreadyRevoked_noChange() {
        Certificate cert = new Certificate();
        cert.setCertStatus("revoked");
        cert.setRevocationReason("keyCompromise");

        when(certificateRepository.findByCredential_IdOrderByCertOrderAsc(1L))
            .thenReturn(java.util.List.of(cert));

        service.revokeCertificate(1L, "cessationOfOperation");

        // Status should remain unchanged
        assertThat(cert.getCertStatus()).isEqualTo("revoked");
        assertThat(cert.getRevocationReason()).isEqualTo("keyCompromise");
        verify(certificateRepository, never()).save(any());
    }

    @Test
    @DisplayName("Certificate DER encoding is valid and parseable by standard Java tools")
    void certDer_isParseable() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        gen.initialize(2048, new SecureRandom());
        KeyPair kp = gen.generateKeyPair();

        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));
        when(certificateRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        CertificateRequest request = new CertificateRequest("testUser", 1L, "RSA", kp.getPublic().getEncoded());
        Certificate cert = service.issueCertificate(request);

        // Parse with standard Java
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        java.security.cert.Certificate parsed = cf.generateCertificate(
            new ByteArrayInputStream(cert.getCertDer()));

        assertThat(parsed).isNotNull();
        assertThat(parsed).isInstanceOf(X509Certificate.class);
    }
}
