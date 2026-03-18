package com.csc.rssp.cert;

import com.csc.rssp.common.entity.Certificate;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.repository.CertificateRepository;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.error.CscException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

/**
 * CR-002 — Self-signed CA implementation using Bouncy Castle X509v3CertificateBuilder.
 * Issues end-entity certificates signed by the in-memory CA keypair.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SelfSignedCertificateService implements CertificateService {

    private final CaKeyPair caKeyPair;
    private final CertificateRepository certificateRepository;
    private final CredentialRepository credentialRepository;
    private final CertificateProperties certificateProperties;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Override
    @Transactional
    public Certificate issueCertificate(CertificateRequest request) {
        log.info("Issuing certificate for userId={}, credentialId={}", request.userId(), request.credentialId());

        Credential credential = credentialRepository.findById(request.credentialId())
            .orElseThrow(() -> new IllegalArgumentException("Credential not found: " + request.credentialId()));

        try {
            PublicKey subjectPublicKey = decodePublicKey(request.keyAlgorithm(), request.publicKeyDer());

            // Certificate validity: 2 years from now
            LocalDateTime now = LocalDateTime.now();
            LocalDateTime notAfterLdt = now.plusYears(2);
            Date notBefore = Date.from(now.atZone(ZoneId.systemDefault()).toInstant());
            Date notAfter = Date.from(notAfterLdt.atZone(ZoneId.systemDefault()).toInstant());

            // Serial number: random 128-bit BigInteger
            BigInteger serialNumber = new BigInteger(128, new SecureRandom()).abs();

            // Subject DN: CN={userId},O={org},C={country}
            X500Name subjectDN = new X500Name(certificateProperties.buildSubjectDn(request.userId()));
            X500Name issuerDN = new X500Name(caKeyPair.getSubjectDn());

            X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuerDN, serialNumber, notBefore, notAfter, subjectDN, subjectPublicKey);

            // Extensions
            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

            // BasicConstraints: not a CA
            certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));

            // KeyUsage: digitalSignature
            certBuilder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature));

            // ExtendedKeyUsage: id-kp-emailProtection
            certBuilder.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_emailProtection));

            // SubjectKeyIdentifier
            certBuilder.addExtension(Extension.subjectKeyIdentifier, false,
                extUtils.createSubjectKeyIdentifier(subjectPublicKey));

            // AuthorityKeyIdentifier
            certBuilder.addExtension(Extension.authorityKeyIdentifier, false,
                extUtils.createAuthorityKeyIdentifier(caKeyPair.getPublicKey()));

            // Sign with CA private key using SHA256withRSA
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(caKeyPair.getPrivateKey());

            X509Certificate x509Cert = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(certBuilder.build(signer));

            byte[] certDer = x509Cert.getEncoded();

            // Compute SHA-256 fingerprint
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            String certSha256 = HexFormat.of().formatHex(sha256.digest(certDer));

            // Persist
            Certificate certEntity = new Certificate();
            certEntity.setCredential(credential);
            certEntity.setCertOrder(0);
            certEntity.setCertStatus("valid");
            certEntity.setSerialNumber(serialNumber.toString(16).toUpperCase());
            certEntity.setSubjectDn(subjectDN.toString());
            certEntity.setIssuerDn(issuerDN.toString());
            certEntity.setValidFrom(now);
            certEntity.setValidTo(notAfterLdt);
            certEntity.setCertDer(certDer);
            certEntity.setCertSha256(certSha256);

            Certificate saved = certificateRepository.save(certEntity);
            log.info("Certificate issued: serial={}, credentialId={}", serialNumber.toString(16), request.credentialId());
            return saved;

        } catch (CscException e) {
            throw e;
        } catch (Exception e) {
            log.error("Certificate issuance failed for credentialId={}: {}", request.credentialId(), e.getMessage());
            throw CscException.serverError("Certificate issuance failed: " + e.getMessage());
        }
    }

    @Override
    @Transactional
    public void revokeCertificate(Long credentialId, String reason) {
        log.info("Revoking certificate for credentialId={}, reason={}", credentialId, reason);
        List<Certificate> certs = certificateRepository.findByCredential_IdOrderByCertOrderAsc(credentialId);
        for (Certificate cert : certs) {
            if ("valid".equals(cert.getCertStatus())) {
                cert.setCertStatus("revoked");
                cert.setRevocationReason(reason);
                cert.setRevokedAt(LocalDateTime.now());
                certificateRepository.save(cert);
            }
        }
    }

    @Override
    public List<Certificate> getCertificateChain(Long credentialId) {
        return certificateRepository.findByCredential_IdOrderByCertOrderAsc(credentialId);
    }

    // ---- Private helpers ----

    private PublicKey decodePublicKey(String algorithm, byte[] derBytes) throws GeneralSecurityException {
        KeyFactory factory;
        if ("EC".equalsIgnoreCase(algorithm)) {
            factory = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        } else {
            factory = KeyFactory.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        }
        return factory.generatePublic(new X509EncodedKeySpec(derBytes));
    }
}
