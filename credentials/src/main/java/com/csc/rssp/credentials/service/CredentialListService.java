package com.csc.rssp.credentials.service;

import com.csc.rssp.common.dto.credentials.CredentialInfo;
import com.csc.rssp.common.dto.credentials.CredentialsListRequest;
import com.csc.rssp.common.dto.credentials.CredentialsListResponse;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * CR-003 — Service for credentials/list endpoint.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialListService {

    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final CredentialInfoAssembler assembler;

    @Transactional(readOnly = true)
    public CredentialsListResponse listCredentials(String userId, CredentialsListRequest request) {
        // Verify user exists
        userRepository.findByUserId(userId)
            .orElseThrow(() -> CscException.unauthorized("User not found: " + userId));

        List<Credential> credentials = credentialRepository.findByUser_UserId(userId);

        // CRED-M1: Filter to only valid credentials if onlyValid=true
        if (Boolean.TRUE.equals(request.onlyValid())) {
            credentials = credentials.stream()
                .filter(c -> "enabled".equals(c.getKeyStatus()))
                .toList();
        }

        // CSC spec: if no filter, return all owned credentials
        List<String> credentialIDs = credentials.stream()
            .map(Credential::getCredentialId)
            .toList();

        // Build credentialInfos only if credentialInfo=true requested
        List<CredentialInfo> credentialInfos = null;
        if (Boolean.TRUE.equals(request.credentialInfo())) {
            String certificates = request.certificates();
            credentialInfos = credentials.stream()
                .map(c -> assembler.toCredentialInfo(c, certificates, request.certInfo(), request.authInfo()))
                .toList();
        }

        log.info("Credentials listed: user={}, count={}", userId, credentialIDs.size());
        return new CredentialsListResponse(credentialIDs, credentialInfos, null);
    }
}
