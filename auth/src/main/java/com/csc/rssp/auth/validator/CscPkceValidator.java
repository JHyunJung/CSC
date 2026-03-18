package com.csc.rssp.auth.validator;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * AU-004 — PKCE mandatory enforcement (RFC 7636).
 *
 * Rules enforced:
 * 1. code_challenge MUST be present in all authorization requests.
 * 2. code_challenge_method MUST be "S256" — "plain" is rejected.
 * 3. Missing code_challenge → invalid_request error.
 */
@Component
public class CscPkceValidator {

    private static final String CODE_CHALLENGE_PARAM = "code_challenge";
    private static final String CODE_CHALLENGE_METHOD_PARAM = "code_challenge_method";
    private static final String S256_METHOD = "S256";
    private static final String PLAIN_METHOD = "plain";

    /**
     * Validate PKCE parameters on an authorization request.
     * Throws OAuth2AuthorizationCodeRequestAuthenticationException if PKCE is invalid.
     *
     * @param request the HTTP servlet request from /oauth2/authorize
     */
    public void validate(HttpServletRequest request) {
        String codeChallenge = request.getParameter(CODE_CHALLENGE_PARAM);
        String codeChallengeMethod = request.getParameter(CODE_CHALLENGE_METHOD_PARAM);

        // Only enforce PKCE on authorization code requests
        String responseType = request.getParameter("response_type");
        if (!"code".equals(responseType)) {
            return;
        }

        // 1. code_challenge MUST be present
        if (!StringUtils.hasText(codeChallenge)) {
            OAuth2Error error = new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST,
                    "PKCE is mandatory: code_challenge parameter is required",
                    null
            );
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(error, null);
        }

        // 2. code_challenge_method = "plain" is explicitly rejected
        if (PLAIN_METHOD.equalsIgnoreCase(codeChallengeMethod)) {
            OAuth2Error error = new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST,
                    "PKCE code_challenge_method 'plain' is not allowed; use S256",
                    null
            );
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(error, null);
        }

        // 3. If method specified, it must be S256
        if (StringUtils.hasText(codeChallengeMethod) && !S256_METHOD.equalsIgnoreCase(codeChallengeMethod)) {
            OAuth2Error error = new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST,
                    "Unsupported code_challenge_method: only S256 is allowed",
                    null
            );
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(error, null);
        }
    }
}
