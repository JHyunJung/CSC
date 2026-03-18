package com.csc.rssp.auth.controller;

import com.csc.rssp.auth.dto.AuthRevokeRequest;
import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.csc.rssp.common.entity.Token;
import com.csc.rssp.common.repository.TokenRepository;
import com.csc.rssp.common.repository.UserRepository;

import com.csc.rssp.common.util.HashUtil;
import jakarta.validation.Valid;
import java.time.LocalDateTime;
import java.util.Optional;

/**
 * AU-010 — POST /csc/v2/auth/revoke
 *
 * Revokes a service token issued by auth/login.
 * The Bearer token in the Authorization header is used to authenticate the request.
 *
 * AUTH-C2: token in request body is REQUIRED (@NotBlank via DTO validation).
 * AUTH-C3: accepts JSON body (AuthRevokeRequest) instead of @RequestParam.
 * AUTH-H4: token_type_hint parameter is now supported (informational hint).
 * AUTH-H5: invalid/unknown tokens return HTTP 400 instead of silently succeeding.
 * AUTH-H6: revoking a refresh_token also cascade-revokes all access_tokens for that user.
 *
 * Returns 204 No Content on success per RFC 7009.
 *
 * Note: For OAuth2 AS tokens (/oauth2/token), revocation is at /oauth2/revoke (AU-006)
 * which is handled natively by Spring Authorization Server.
 */
@RestController
@RequestMapping(CscConstants.BASE_PATH + "/auth/revoke")
public class AuthRevokeController {

    private static final Logger log = LoggerFactory.getLogger(AuthRevokeController.class);

    private final TokenRepository tokenRepository;
    private final UserRepository userRepository;

    public AuthRevokeController(TokenRepository tokenRepository, UserRepository userRepository) {
        this.tokenRepository = tokenRepository;
        this.userRepository = userRepository;
    }

    /**
     * POST /csc/v2/auth/revoke
     *
     * Requires Bearer token in Authorization header (validated by resource server).
     * Request body must contain the token to revoke.
     *
     * @param jwt      the authenticated JWT (Bearer token from Authorization header)
     * @param request  JSON body with required token, optional token_type_hint and clientData
     * @return 204 No Content on success
     */
    @PostMapping(produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Void> revoke(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody(required = false) @Valid AuthRevokeRequest request) {

        if (jwt == null) {
            throw new CscException(
                    CscErrorResponse.INVALID_TOKEN,
                    "Bearer token required for token revocation",
                    HttpStatus.UNAUTHORIZED
            );
        }

        // AUTH-C2: token field is required in request body
        if (request == null || request.token() == null || request.token().isBlank()) {
            log.debug("Token revocation request missing token in body");
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "token is required in request body",
                    HttpStatus.BAD_REQUEST
            );
        }

        String tokenToRevoke = request.token();

        // AUTH-H5: look up token by hash — return 400 if not found
        String hash = hashToken(tokenToRevoke);
        Optional<Token> dbTokenOpt = tokenRepository.findByTokenHash(hash);

        if (dbTokenOpt.isEmpty()) {
            log.warn("Token revocation failed: token not found");
            throw CscException.invalidRequest("Invalid or unknown token");
        }

        Token dbToken = dbTokenOpt.get();

        // AUTH-H6: if the token being revoked is a refresh_token, cascade-revoke all
        // access_tokens for that same user so all active sessions are terminated
        String tokenType = dbToken.getTokenType();
        LocalDateTime now = LocalDateTime.now();

        if ("refresh".equals(tokenType)) {
            Long userId = dbToken.getUser().getId();
            tokenRepository.revokeByUserAndType(userId, "access", now);
            log.info("Cascade-revoked access tokens for user id: {} (refresh token revoked)", userId);
        }

        // AUTH-H4: token_type_hint is accepted for informational purposes;
        // actual revocation is always based on the token hash lookup above.
        if (request.tokenTypeHint() != null) {
            log.debug("token_type_hint provided: {}", request.tokenTypeHint());
        }

        // Revoke the specified token
        tokenRepository.revokeByHash(hash, now);
        log.info("Token revoked for user: {}", jwt.getSubject());

        return ResponseEntity.noContent().build();
    }

    /**
     * SHA-256 hash a token value for safe lookup.
     */
    private String hashToken(String tokenValue) {
        return HashUtil.sha256Hex(tokenValue);
    }
}
