package com.csc.rssp.credentials.service;

import com.csc.rssp.common.dto.credentials.CredentialInfo;
import com.csc.rssp.common.dto.credentials.CredentialsInfoRequest;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * CR-004 — Service for credentials/info endpoint.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialInfoService {

    private final CredentialRepository credentialRepository;
    private final CredentialInfoAssembler assembler;

    @Transactional(readOnly = true)
    public CredentialInfo getCredentialInfo(String userId, CredentialsInfoRequest request) {
        log.debug("Getting credential info: credentialID={}, userId={}", request.credentialID(), userId);
        Credential credential = findAndVerifyOwnership(userId, request.credentialID());

        String certificates = request.certificates() != null ? request.certificates() : "none";
        log.info("Credential info returned: credentialID={}, user={}", request.credentialID(), userId);
        return assembler.toCredentialInfo(credential, certificates, request.certInfo(), request.authInfo());
    }

    private Credential findAndVerifyOwnership(String userId, String credentialID) {
        Credential credential = credentialRepository.findByCredentialId(credentialID)
            .orElseThrow(() -> CscException.invalidRequest("Credential not found: " + credentialID));

        if (!credential.getUser().getUserId().equals(userId)) {
            throw CscException.invalidRequest("Credential not found: " + credentialID);
        }

        return credential;
    }
}
