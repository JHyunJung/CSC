package com.csc.rssp;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

import java.security.Security;

/**
 * CSC API V2.2 RSSP Server — Spring Boot Application Entry Point.
 * Registers BouncyCastle as JCE security provider at startup.
 */
@SpringBootApplication(scanBasePackages = "com.csc.rssp")
@ConfigurationPropertiesScan
public class CscRsspApplication {

    static {
        // Register BouncyCastle as JCE provider (must happen before Spring context loads)
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
    }

    public static void main(String[] args) {
        SpringApplication.run(CscRsspApplication.class, args);
    }
}
