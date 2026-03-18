package com.csc.rssp.credentials.controller;

import com.csc.rssp.common.dto.credentials.CredentialsListRequest;
import com.csc.rssp.common.dto.credentials.CredentialsListResponse;
import com.csc.rssp.credentials.service.CredentialListService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CR-003 — POST /csc/v2/credentials/list
 * Returns the list of credential IDs (and optionally their info) for the authenticated user.
 */
@Slf4j
@RestController
@RequestMapping("/csc/v2/credentials")
@RequiredArgsConstructor
public class CredentialListController {

    private final CredentialListService credentialListService;

    @PostMapping("/list")
    public ResponseEntity<CredentialsListResponse> list(
            @RequestBody(required = false) CredentialsListRequest request,
            Authentication authentication) {

        String userId = authentication.getName();
        log.debug("POST /credentials/list user={}, onlyValid={}", userId,
                request != null ? request.onlyValid() : null);
        // CredentialsListRequest has 10 fields: userID, credentialInfo, certificates, certInfo,
        // authInfo, onlyValid, lang, clientData, pageToken, maxResults
        CredentialsListRequest effectiveRequest = request != null ? request
            : new CredentialsListRequest(null, null, null, null, null, null, null, null, null, null);

        CredentialsListResponse response = credentialListService.listCredentials(userId, effectiveRequest);
        return ResponseEntity.ok(response);
    }
}
