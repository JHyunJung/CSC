package com.csc.rssp.signatures.config;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.context.annotation.Configuration;

import jakarta.annotation.PostConstruct;
import java.security.Security;

/**
 * SG-001 / SG-100 — Signatures module configuration.
 *
 * Security rules for /csc/v2/signatures/** are already established by the auth module's
 * AuthSecurityConfig (Order 2) which handles scope-based access control.
 *
 * This class ensures Bouncy Castle provider is registered at module startup.
 * The auth module AuthSecurityConfig at Order(2) covers:
 *   - /signatures/signHash   : SCOPE_credential
 *   - /signatures/signDoc    : SCOPE_credential
 *   - /signatures/**         : authenticated (includes /timestamp)
 */
@Configuration
public class SignatureSecurityConfig {

    @PostConstruct
    public void registerBouncyCastle() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }
}
