package com.csc.rssp.credentials.controller;

import com.csc.rssp.credentials.dto.CredentialDeleteRequest;
import com.csc.rssp.credentials.service.CredentialDeleteService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CR-006 — POST /csc/v2/credentials/delete
 * Deletes a credential (and its key + certificate) for the authenticated user.
 * Requires scope: credential-deletion
 */
@Slf4j
@RestController
@RequestMapping("/csc/v2/credentials")
@RequiredArgsConstructor
public class CredentialDeleteController {

    private final CredentialDeleteService credentialDeleteService;

    @PostMapping("/delete")
    @PreAuthorize("hasAuthority('SCOPE_credential-deletion')")
    public ResponseEntity<Void> delete(
            @Valid @RequestBody CredentialDeleteRequest request,
            Authentication authentication) {

        String userId = authentication.getName();
        log.debug("POST /credentials/delete user={}", userId);
        credentialDeleteService.deleteCredential(userId, request);
        // CRED-H1: Return HTTP 204 No Content on successful deletion
        return ResponseEntity.noContent().build();
    }
}
