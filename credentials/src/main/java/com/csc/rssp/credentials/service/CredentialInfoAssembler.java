package com.csc.rssp.credentials.service;

import com.csc.rssp.common.dto.credentials.CredentialInfo;
import com.csc.rssp.common.entity.Certificate;
import com.csc.rssp.common.entity.Credential;
import org.springframework.stereotype.Component;

import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.ArrayList;

/**
 * Assembles CredentialInfo DTOs from Credential entities.
 * Shared by list, info, and create endpoints.
 */
@Component
public class CredentialInfoAssembler {

    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'");

    /**
     * Build a full CredentialInfo including key, cert, and auth info.
     */
    public CredentialInfo toCredentialInfo(Credential credential, String certificates,
                                            Boolean certInfo, Boolean authInfo) {
        return new CredentialInfo(
            credential.getCredentialId(),
            credential.getDescription(),
            credential.getSignatureQualifier(),
            buildKeyInfo(credential),
            buildCertInfo(credential, certificates, certInfo),
            buildAuthInfo(credential, authInfo),
            credential.getMultisign(),
            credential.getLang(),
            "1"  // CRED-M3: SCAL1 for v1
        );
    }

    private CredentialInfo.KeyInfo buildKeyInfo(Credential credential) {
        List<String> algos;
        if ("RSA".equalsIgnoreCase(credential.getKeyAlgorithm())) {
            algos = List.of("1.2.840.113549.1.1.11"); // sha256WithRSAEncryption
        } else {
            // EC — use appropriate OID based on curve
            algos = List.of("1.2.840.10045.4.3.2"); // ecdsa-with-SHA256
        }

        return new CredentialInfo.KeyInfo(
            credential.getKeyStatus(),
            algos,
            credential.getKeyLength(),
            credential.getKeyCurve()
        );
    }

    private CredentialInfo.CertInfo buildCertInfo(Credential credential, String certificates,
                                                    Boolean certInfo) {
        List<Certificate> certs = credential.getCertificates();
        if (certs == null || certs.isEmpty()) {
            return null;
        }

        Certificate endEntity = certs.stream()
            .filter(c -> c.getCertOrder() == 0)
            .findFirst()
            .orElse(certs.get(0));

        // CRED-H5: Default "certificates" to "single" when null (was "none")
        String certsParam = certificates != null ? certificates : "single";

        // Build certificate DER list based on "certificates" parameter
        List<String> certList = null;
        if (!certsParam.equals("none")) {
            if (certsParam.equals("single")) {
                certList = List.of(Base64.getEncoder().encodeToString(endEntity.getCertDer()));
            } else if (certsParam.equals("chain")) {
                certList = certs.stream()
                    .map(c -> Base64.getEncoder().encodeToString(c.getCertDer()))
                    .toList();
            }
        }

        // Build certInfo fields (issuerDN, serialNumber, etc.)
        // CRED-M4: CertInfo now has qcStatements (null for v1) and policy (empty list)
        if (Boolean.TRUE.equals(certInfo)) {
            return new CredentialInfo.CertInfo(
                endEntity.getCertStatus(),
                certList,
                endEntity.getIssuerDn(),
                endEntity.getSerialNumber(),
                endEntity.getSubjectDn(),
                endEntity.getValidFrom() != null ? endEntity.getValidFrom().format(ISO_FMT) : null,
                endEntity.getValidTo() != null ? endEntity.getValidTo().format(ISO_FMT) : null,
                null,         // CRED-H6/M4: qcStatements — null for v1 (no QC cert support yet)
                List.of()     // CRED-M4: policy — empty list for v1
            );
        }

        return new CredentialInfo.CertInfo(
            endEntity.getCertStatus(),
            certList,
            null, null, null, null, null,
            null,     // qcStatements
            null      // policy
        );
    }

    private CredentialInfo.AuthInfo buildAuthInfo(Credential credential, Boolean authInfo) {
        if (!Boolean.TRUE.equals(authInfo)) {
            return new CredentialInfo.AuthInfo(credential.getAuthMode(), null, null);
        }

        List<CredentialInfo.AuthInfo.AuthObject> objects = List.of(
            new CredentialInfo.AuthInfo.AuthObject("Password", "PIN", "PIN", null, "A", null),
            new CredentialInfo.AuthInfo.AuthObject("Password", "OTP", "OTP", null, "N", "totp")
        );

        return new CredentialInfo.AuthInfo(
            credential.getAuthMode(),
            credential.getAuthExpression() != null ? credential.getAuthExpression() : "PIN AND OTP",
            objects
        );
    }
}
