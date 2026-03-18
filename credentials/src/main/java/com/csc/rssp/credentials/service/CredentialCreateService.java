package com.csc.rssp.credentials.service;

import com.csc.rssp.cert.CertificateRequest;
import com.csc.rssp.cert.CertificateService;
import com.csc.rssp.common.dto.credentials.CredentialInfo;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.UserRepository;
import com.csc.rssp.credentials.dto.CredentialCreateRequest;
import com.csc.rssp.credentials.dto.CredentialCreateResponse;
import com.csc.rssp.hsm.KeyAlgorithm;
import com.csc.rssp.hsm.KeyManagementService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

/**
 * CR-005 — Service for credentials/create endpoint.
 * Orchestrates: key generation (CR-001) + certificate issuance (CR-002) + credential persistence.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialCreateService {

    private final UserRepository userRepository;
    private final CredentialRepository credentialRepository;
    private final KeyManagementService keyManagementService;
    private final CertificateService certificateService;
    private final PasswordEncoder passwordEncoder;
    private final CredentialInfoAssembler assembler;

    @Transactional(rollbackFor = Exception.class)
    public CredentialCreateResponse createCredential(String userId, CredentialCreateRequest request) {
        log.debug("Creating credential for userId={}, keyAlgo={}", userId, request.credentialCreationRequest().keyAlgo());

        User user = userRepository.findByUserId(userId)
            .orElseThrow(() -> CscException.unauthorized("User not found: " + userId));

        // CRED-C1: Unwrap the nested credentialCreationRequest
        var inner = request.credentialCreationRequest();

        // Validate key algorithm
        KeyAlgorithm algo;
        try {
            algo = KeyAlgorithm.valueOf(inner.keyAlgo().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw CscException.invalidRequest("Unsupported keyAlgo: " + inner.keyAlgo());
        }

        // Determine key size or curve
        int keySizeOrCurve = resolveKeySizeOrCurve(algo, inner);

        // Create credential entity first (before key generation — key needs the credential ID)
        Credential credential = new Credential();
        credential.setCredentialId(UUID.randomUUID().toString());
        credential.setUser(user);
        credential.setDescription(inner.description());
        credential.setKeyAlgorithm(algo.name());
        credential.setLang(inner.lang());
        credential.setAuthMode("explicit");
        credential.setAuthExpression("PIN AND OTP");
        credential.setMultisign(10);

        if (algo == KeyAlgorithm.RSA) {
            credential.setKeyLength(keySizeOrCurve);
        } else {
            credential.setKeyCurve(resolveCurveName(keySizeOrCurve));
        }

        // Hash and store PIN if provided
        if (inner.PIN() != null && !inner.PIN().isBlank()) {
            credential.setPinHash(passwordEncoder.encode(inner.PIN()));
        }

        Credential savedCredential = credentialRepository.save(credential);

        // Generate key pair — stored encrypted in key_store
        byte[] publicKeyDer = keyManagementService.generateKeyPair(algo, keySizeOrCurve, savedCredential.getId());
        log.debug("Key pair generated for credentialId={}", savedCredential.getCredentialId());

        // Issue X.509 certificate — use certificatePolicy from inner request (CRED-C2)
        CertificateRequest certRequest = new CertificateRequest(
            userId, savedCredential.getId(), algo.name(), publicKeyDer);
        certificateService.issueCertificate(certRequest);
        log.debug("Certificate issued for credentialId={}", savedCredential.getCredentialId());

        log.info("Credential created: credentialId={}, userId={}, algo={}",
            savedCredential.getCredentialId(), userId, algo);

        // CRED-C2: Return full CredentialInfo in response
        CredentialInfo credentialInfo = assembler.toCredentialInfo(savedCredential, "single", true, true);
        return new CredentialCreateResponse(savedCredential.getCredentialId(), credentialInfo);
    }

    private int resolveKeySizeOrCurve(KeyAlgorithm algo,
                                       CredentialCreateRequest.CredentialCreationRequest inner) {
        if (algo == KeyAlgorithm.RSA) {
            int keyLen = inner.keyLen() != null ? inner.keyLen() : 2048;
            if (keyLen != 2048 && keyLen != 3072 && keyLen != 4096) {
                throw CscException.invalidRequest("RSA keyLen must be 2048, 3072, or 4096");
            }
            return keyLen;
        } else {
            // EC — parse curve
            String curve = inner.keyCurve() != null ? inner.keyCurve() : "P-256";
            return switch (curve) {
                case "P-256" -> 256;
                case "P-384" -> 384;
                case "P-521" -> 521;
                default -> throw CscException.invalidRequest("Unsupported EC curve: " + curve);
            };
        }
    }

    private String resolveCurveName(int curveParam) {
        return switch (curveParam) {
            case 256 -> "P-256";
            case 384 -> "P-384";
            case 521 -> "P-521";
            default -> "P-256";
        };
    }
}
