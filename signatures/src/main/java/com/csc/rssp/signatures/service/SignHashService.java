package com.csc.rssp.signatures.service;

import com.csc.rssp.common.dto.signatures.SignHashRequest;
import com.csc.rssp.common.dto.signatures.SignHashResponse;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.service.CredentialAccessValidator;
import com.csc.rssp.credentials.service.SadValidator;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.algorithm.SignAlgorithmMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * SG-001 — signHash service.
 * Validates SAD, resolves algorithm, signs each hash using KeyManagementService.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SignHashService {

    private final CredentialAccessValidator credentialAccessValidator;
    private final KeyManagementService keyManagementService;
    private final SadValidator sadValidator;

    /**
     * Sign one or more pre-computed hash values.
     *
     * @param request             the signHash request
     * @param authenticatedUserId the JWT subject (authenticated user ID)
     * @return list of Base64-encoded signatures
     */
    public SignHashResponse signHash(SignHashRequest request, String authenticatedUserId) {
        log.debug("signHash requested: credentialID={}, numHashes={}, signAlgo={}",
                request.credentialID(), request.hashes() != null ? request.hashes().size() : 0, request.signAlgo());

        // SIG-H1: Reject asynchronous operation mode
        if ("A".equalsIgnoreCase(request.operationMode())) {
            log.warn("Asynchronous operation mode rejected for signHash");
            throw CscException.notSupported("asynchronous operation mode");
        }

        // 1. Resolve and validate credential (ownership + key status)
        Credential credential = credentialAccessValidator.validateWithKeyStore(
                request.credentialID(), authenticatedUserId);

        // 2. Validate hashAlgorithmOID (only if provided — SIG-M3)
        if (request.hashAlgorithmOID() != null && !request.hashAlgorithmOID().isBlank()) {
            if (!SignAlgorithmMapper.isHashSupported(request.hashAlgorithmOID())) {
                throw CscException.invalidRequest(
                        "Unsupported hashAlgorithmOID: " + request.hashAlgorithmOID());
            }
        }

        // 3. Validate signAlgo OID
        if (!SignAlgorithmMapper.isSupported(request.signAlgo())) {
            throw CscException.invalidRequest(
                    "Unsupported signAlgo OID: " + request.signAlgo());
        }
        String jcaAlgorithm = SignAlgorithmMapper.toJcaAlgorithm(request.signAlgo());

        // 4. Validate SAD (must be present for explicit auth — SIG-M2)
        if (request.SAD() != null && !request.SAD().isBlank()) {
            sadValidator.validateAndConsume(request.SAD(), request.credentialID());
        } else {
            throw CscException.invalidSad("SAD is required for signHash");
        }

        // 5. Sign each hash (SIG-C1: field is hashes; ERR-H3: validate Base64)
        Long credentialDbId = credential.getId();
        List<String> signatures = new ArrayList<>(request.hashes().size());

        for (String hashBase64 : request.hashes()) {
            byte[] hashBytes;
            try {
                hashBytes = Base64.getDecoder().decode(hashBase64);
            } catch (IllegalArgumentException e) {
                throw CscException.invalidHash("Invalid Base64 hash value: " + hashBase64);
            }

            byte[] signatureBytes = keyManagementService.sign(credentialDbId, hashBytes, jcaAlgorithm);
            signatures.add(Base64.getEncoder().encodeToString(signatureBytes));
        }

        log.info("signHash completed: credentialID={}, numHashes={}, algo={}",
                request.credentialID(), signatures.size(), jcaAlgorithm);

        return new SignHashResponse(signatures, UUID.randomUUID().toString());
    }
}
