package com.csc.rssp.auth.controller;

import com.csc.rssp.auth.dto.AuthLoginRequest;
import com.csc.rssp.auth.dto.LoginResponse;
import com.csc.rssp.auth.service.AuthLoginService;
import com.csc.rssp.auth.util.BasicAuthDecoder;
import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * AU-009 — POST /csc/v2/auth/login
 *
 * Authenticates via HTTP Basic Auth and issues:
 * - access_token (service scope, 1 hour)
 * - refresh_token (24h default, 7 days with rememberMe=true) — only if rememberMe=true (AUTH-M2)
 *
 * If refresh_token is supplied in the request body, performs a token refresh
 * instead of password-based login (AUTH-C1).
 *
 * Token response includes Cache-Control: no-store per OAuth 2.0 security BCP.
 */
@RestController
@RequestMapping(CscConstants.BASE_PATH + "/auth/login")
public class AuthLoginController {

    private static final Logger log = LoggerFactory.getLogger(AuthLoginController.class);

    private final AuthLoginService authLoginService;

    public AuthLoginController(AuthLoginService authLoginService) {
        this.authLoginService = authLoginService;
    }

    /**
     * POST /csc/v2/auth/login
     *
     * @param authorizationHeader  HTTP Basic auth: "Basic {base64(user:pass)}"
     * @param request              optional JSON body with rememberMe, refresh_token, clientData
     * @return LoginResponse with access_token and optionally refresh_token
     */
    @PostMapping(produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<LoginResponse> login(
            @RequestHeader(value = "Authorization", required = false) String authorizationHeader,
            @RequestBody(required = false) AuthLoginRequest request) {

        // AUTH-C1: If refresh_token is present in body, perform token refresh flow
        if (request != null && request.refreshToken() != null) {
            log.debug("Token refresh requested");
            LoginResponse response = authLoginService.refreshLogin(request.refreshToken());
            return ResponseEntity.ok()
                    .cacheControl(CacheControl.noStore())
                    .header("Pragma", "no-cache")
                    .body(response);
        }

        // AUTH-H3: Missing or malformed Authorization header — return 400 Bad Request
        if (authorizationHeader == null || !authorizationHeader.startsWith("Basic ")) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "Authorization header with Basic authentication is required",
                    HttpStatus.BAD_REQUEST
            );
        }

        String[] credentials = BasicAuthDecoder.decode(authorizationHeader);
        String username = credentials[0];
        String password = credentials[1];

        // AUTH-M2: extract rememberMe from body (default false if body absent or field null)
        boolean rememberMe = request != null && Boolean.TRUE.equals(request.rememberMe());

        log.debug("Login attempt for user: {}", username);
        LoginResponse response = authLoginService.login(username, password, rememberMe);

        // OAuth 2.0 security: token responses must not be cached
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header("Pragma", "no-cache")
                .body(response);
    }

}
