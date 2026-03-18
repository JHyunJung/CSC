package com.csc.rssp.credentials.controller;

import com.csc.rssp.credentials.dto.CredentialCreateRequest;
import com.csc.rssp.credentials.dto.CredentialCreateResponse;
import com.csc.rssp.credentials.service.CredentialCreateService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CR-005 — POST /csc/v2/credentials/create
 * Creates a new credential (key pair + certificate) for the authenticated user.
 * Requires scope: credential-creation
 */
@Slf4j
@RestController
@RequestMapping("/csc/v2/credentials")
@RequiredArgsConstructor
public class CredentialCreateController {

    private final CredentialCreateService credentialCreateService;

    @PostMapping("/create")
    @PreAuthorize("hasAuthority('SCOPE_credential-creation')")
    public ResponseEntity<CredentialCreateResponse> create(
            @Valid @RequestBody CredentialCreateRequest request,
            Authentication authentication) {

        String userId = authentication.getName();
        log.debug("POST /credentials/create user={}", userId);
        CredentialCreateResponse response = credentialCreateService.createCredential(userId, request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }
}
