package com.csc.rssp.credentials.controller;

import com.csc.rssp.common.dto.credentials.CredentialsAuthorizeRequest;
import com.csc.rssp.common.dto.credentials.CredentialsAuthorizeResponse;
import com.csc.rssp.credentials.service.CredentialAuthorizeService;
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
 * CR-007 — POST /csc/v2/credentials/authorize
 * Explicit authorization: validates PIN + OTP, issues SAD token.
 */
@Slf4j
@RestController
@RequestMapping("/csc/v2/credentials")
@RequiredArgsConstructor
public class CredentialAuthorizeController {

    private final CredentialAuthorizeService credentialAuthorizeService;

    @PostMapping("/authorize")
    public ResponseEntity<CredentialsAuthorizeResponse> authorize(
            @Valid @RequestBody CredentialsAuthorizeRequest request,
            Authentication authentication) {

        String userId = authentication.getName();
        log.debug("POST /credentials/authorize credentialID={}, user={}", request.credentialID(), userId);
        CredentialsAuthorizeResponse response = credentialAuthorizeService.authorize(userId, request);
        return ResponseEntity.ok(response);
    }
}
