package com.csc.rssp.credentials.controller;

import com.csc.rssp.common.dto.credentials.CredentialInfo;
import com.csc.rssp.common.dto.credentials.CredentialsInfoRequest;
import com.csc.rssp.credentials.service.CredentialInfoService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CR-004 — POST /csc/v2/credentials/info
 * Returns detailed info for a specific credential.
 */
@Slf4j
@RestController
@RequestMapping("/csc/v2/credentials")
@RequiredArgsConstructor
public class CredentialInfoController {

    private final CredentialInfoService credentialInfoService;

    @PostMapping("/info")
    public ResponseEntity<CredentialInfo> info(
            @Valid @RequestBody CredentialsInfoRequest request,
            Authentication authentication) {

        String userId = authentication.getName();
        log.debug("POST /credentials/info credentialID={}, user={}", request.credentialID(), userId);
        CredentialInfo credentialInfo = credentialInfoService.getCredentialInfo(userId, request);
        return ResponseEntity.ok(credentialInfo);
    }
}
