package com.csc.rssp.cert;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import java.security.*;

/**
 * CR-002 — In-memory CA key pair used for self-signing end-entity certificates (v1).
 * Initialized once at application startup via @PostConstruct.
 * NOT persisted — generated fresh each restart (acceptable for v1).
 */
@Slf4j
@Component
@Getter
@RequiredArgsConstructor
public class CaKeyPair {

    private static final int CA_KEY_SIZE = 4096;
    private static final String CA_ALGORITHM = "RSA";

    private final CertificateProperties certificateProperties;

    private KeyPair keyPair;
    private String subjectDn;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @PostConstruct
    public void init() {
        log.info("Initializing in-memory CA key pair (RSA-{})...", CA_KEY_SIZE);
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance(CA_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
            gen.initialize(CA_KEY_SIZE, new SecureRandom());
            this.keyPair = gen.generateKeyPair();
            this.subjectDn = certificateProperties.buildCaSubjectDn();
            log.info("CA key pair initialized successfully.");
        } catch (GeneralSecurityException e) {
            log.error("Failed to initialize CA key pair", e);
            throw new RuntimeException("CA key pair initialization failed", e);
        }
    }

    public PrivateKey getPrivateKey() {
        return keyPair.getPrivate();
    }

    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }
}
