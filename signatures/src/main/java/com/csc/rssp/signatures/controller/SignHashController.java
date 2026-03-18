package com.csc.rssp.signatures.controller;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.signatures.SignHashRequest;
import com.csc.rssp.common.dto.signatures.SignHashResponse;
import com.csc.rssp.signatures.service.SignHashService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

/**
 * SG-001 — POST /csc/v2/signatures/signHash
 * Signs one or more pre-computed hash values using the credential's private key.
 * Requires Bearer JWT with 'credential' scope.
 */
@Slf4j
@RestController
@RequestMapping(CscConstants.BASE_PATH + "/signatures")
@RequiredArgsConstructor
public class SignHashController {

    private final SignHashService signHashService;

    @PostMapping("/signHash")
    @PreAuthorize("hasAuthority('SCOPE_credential')")
    public ResponseEntity<SignHashResponse> signHash(
            @Valid @RequestBody SignHashRequest request,
            Authentication authentication) {
        log.debug("POST /signatures/signHash credentialID={}, user={}",
                request.credentialID(), authentication.getName());
        SignHashResponse response = signHashService.signHash(request, authentication.getName());
        return ResponseEntity.ok(response);
    }
}
