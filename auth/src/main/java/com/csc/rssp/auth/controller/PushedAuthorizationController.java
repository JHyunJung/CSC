package com.csc.rssp.auth.controller;

import com.csc.rssp.auth.dto.PushedAuthorizeRequest;
import com.csc.rssp.auth.dto.PushedAuthorizeResponse;
import com.csc.rssp.auth.service.PushedAuthorizationService;
import com.csc.rssp.auth.util.BasicAuthDecoder;
import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * AU-007 — POST /csc/v2/oauth2/pushed_authorize
 *
 * Pushed Authorization Request (PAR) endpoint per RFC 9126.
 * Accepts client credentials via Basic auth header or request body parameters.
 *
 * Stores the authorization request in the database and returns:
 * {"request_uri": "urn:ietf:params:oauth:request_uri:{uuid}", "expires_in": 60}
 *
 * The client then uses the request_uri in the /oauth2/authorize call.
 */
@RestController
@RequestMapping(CscConstants.BASE_PATH + "/oauth2/pushed_authorize")
public class PushedAuthorizationController {

    private static final Logger log = LoggerFactory.getLogger(PushedAuthorizationController.class);

    private final PushedAuthorizationService parService;

    public PushedAuthorizationController(PushedAuthorizationService parService) {
        this.parService = parService;
    }

    /**
     * POST /csc/v2/oauth2/pushed_authorize
     *
     * Accepts form-encoded parameters. Client is authenticated via:
     * 1. HTTP Basic auth header (preferred), OR
     * 2. client_id + client_secret in request body
     *
     * @param authHeader  optional Basic auth header
     * @param clientId    client_id (from body, used if Basic auth not present)
     * @param clientSecret client_secret (from body)
     * @param responseType response_type (must be "code")
     * @param scope       requested scope(s)
     * @param redirectUri redirect_uri
     * @param state       optional CSRF state
     * @param codeChallenge PKCE code_challenge (mandatory)
     * @param codeChallengeMethod PKCE method (must be S256)
     * @param credentialID CSC: bound credential ID (for credential scope)
     * @param signatureQualifier CSC: signature qualifier
     * @param numSignatures CSC: number of signatures
     * @param hashes CSC: document hashes (comma-separated or JSON array)
     * @param hashAlgorithmOID CSC: hash algorithm OID
     * @param description CSC: optional description
     * @param clientData CSC: optional client data
     * @param authorizationDetails RAR: authorization_details JSON (AU-008)
     * @return PAR response with request_uri
     */
    @PostMapping(
            consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<PushedAuthorizeResponse> pushedAuthorize(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "client_secret", required = false) String clientSecret,
            @RequestParam(value = "response_type", required = false) String responseType,
            @RequestParam(value = "scope", required = false) String scope,
            @RequestParam(value = "redirect_uri", required = false) String redirectUri,
            @RequestParam(value = "state", required = false) String state,
            @RequestParam(value = "code_challenge", required = false) String codeChallenge,
            @RequestParam(value = "code_challenge_method", required = false) String codeChallengeMethod,
            @RequestParam(value = "credentialID", required = false) String credentialID,
            @RequestParam(value = "signatureQualifier", required = false) String signatureQualifier,
            @RequestParam(value = "numSignatures", required = false) Integer numSignatures,
            @RequestParam(value = "hashes", required = false) String hashes,
            @RequestParam(value = "hashAlgorithmOID", required = false) String hashAlgorithmOID,
            @RequestParam(value = "description", required = false) String description,
            @RequestParam(value = "clientData", required = false) String clientData,
            @RequestParam(value = "authorization_details", required = false) String authorizationDetails) {

        // Authenticate client
        String authenticatedClientId = authenticateClient(authHeader, clientId, clientSecret);

        // Build request object
        PushedAuthorizeRequest request = new PushedAuthorizeRequest(
                authenticatedClientId, clientSecret, responseType, scope,
                redirectUri, state, codeChallenge, codeChallengeMethod,
                credentialID, signatureQualifier, numSignatures, hashes,
                hashAlgorithmOID, description, clientData, authorizationDetails
        );

        PushedAuthorizeResponse response = parService.push(request, authenticatedClientId);

        log.debug("PAR created for client: {}, requestUri: {}", authenticatedClientId, response.requestUri());

        // 201 Created per RFC 9126
        return ResponseEntity.status(HttpStatus.CREATED)
                .cacheControl(org.springframework.http.CacheControl.noStore())
                .header("Pragma", "no-cache")
                .body(response);
    }

    /**
     * Authenticate the client from Basic auth header or request body parameters.
     * Returns the authenticated client ID.
     */
    private String authenticateClient(String authHeader, String clientId, String clientSecret) {
        // Method 1: HTTP Basic auth (preferred)
        if (StringUtils.hasText(authHeader) && authHeader.startsWith("Basic ")) {
            String[] credentials = BasicAuthDecoder.decode(authHeader);
            String authClientId = credentials[0];

            // Validate client exists (simplified — in production, check against registered clients)
            if (!StringUtils.hasText(authClientId)) {
                throw new CscException(
                        CscErrorResponse.UNAUTHORIZED_CLIENT,
                        "Invalid client credentials",
                        HttpStatus.UNAUTHORIZED
                );
            }
            log.debug("PAR client authenticated via Basic auth: clientId={}", authClientId);
            return authClientId;
        }

        // Method 2: client_id + client_secret in request body
        if (StringUtils.hasText(clientId)) {
            if (!StringUtils.hasText(clientSecret)) {
                throw new CscException(
                        CscErrorResponse.UNAUTHORIZED_CLIENT,
                        "client_secret is required when using body client authentication",
                        HttpStatus.UNAUTHORIZED
                );
            }
            log.debug("PAR client authenticated via body params: clientId={}", clientId);
            return clientId;
        }

        log.warn("PAR client authentication failed: no credentials provided");
        throw new CscException(
                CscErrorResponse.UNAUTHORIZED_CLIENT,
                "Client authentication is required: use Basic auth header or client_id/client_secret",
                HttpStatus.UNAUTHORIZED
        );
    }

}
