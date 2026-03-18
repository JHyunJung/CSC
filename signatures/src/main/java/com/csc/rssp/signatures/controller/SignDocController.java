package com.csc.rssp.signatures.controller;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.signatures.SignDocRequest;
import com.csc.rssp.common.dto.signatures.SignDocResponse;
import com.csc.rssp.signatures.service.SignDocService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

/**
 * SG-007 — POST /csc/v2/signatures/signDoc
 * Signs documents in the specified AdES format.
 * Requires Bearer JWT with 'credential' scope.
 */
@Slf4j
@RestController
@RequestMapping(CscConstants.BASE_PATH + "/signatures")
@RequiredArgsConstructor
public class SignDocController {

    private final SignDocService signDocService;

    @PostMapping("/signDoc")
    @PreAuthorize("hasAuthority('SCOPE_credential')")
    public ResponseEntity<SignDocResponse> signDoc(
            @Valid @RequestBody SignDocRequest request,
            Authentication authentication) {
        log.debug("POST /signatures/signDoc credentialID={}, user={}",
                request.credentialID(), authentication.getName());
        SignDocResponse response = signDocService.signDoc(request, authentication.getName());
        return ResponseEntity.ok(response);
    }
}
